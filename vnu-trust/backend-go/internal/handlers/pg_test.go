package handlers

// Ha tang CSDL cho test handler: tu dung mot cum Postgres tam (initdb + pg_ctl cua may) tren cong ngau nhien,
// nap db/schema.sql vao mot CSDL mau, moi test nhan mot CSDL rieng nhan ban tu mau (CREATE DATABASE ... TEMPLATE).
// Khong thay CSDL dev/test cua du an. Khong co PostgreSQL tren may => cac test can CSDL bi SKIP (khong do, khong xanh gia):
// test.sh o buoc `service` chay tren may co Docker nen PHAI bao ro so test skip. Co the chi dinh bo cong cu bang
// PG_BIN=/duong/dan/bin.

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/services"
)

var (
	pgOnce   sync.Once
	pgSkip   string // ly do khong dung duoc Postgres
	pgDir    string
	pgBin    string
	pgPort   int
	pgDBSeq  atomic.Int64
	pgAdmin  *pgxpool.Pool
	pgMu     sync.Mutex
	pgReason string
)

func findPGBin() string {
	if d := os.Getenv("PG_BIN"); d != "" {
		return d
	}
	m, _ := filepath.Glob("/usr/lib/postgresql/*/bin")
	if len(m) > 0 {
		return m[len(m)-1]
	}
	return ""
}

func startPG() {
	pgBin = findPGBin()
	if pgBin == "" {
		pgSkip = "khong tim thay PostgreSQL (initdb) tren may; dat PG_BIN"
		return
	}
	var err error
	if pgDir, err = os.MkdirTemp("", "vnu-pgt-"); err != nil {
		pgSkip = err.Error()
		return
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		pgSkip = err.Error()
		return
	}
	pgPort = l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	run := func(name string, args ...string) error {
		out, err := exec.Command(filepath.Join(pgBin, name), args...).CombinedOutput()
		if err != nil {
			pgReason = fmt.Sprintf("%s: %v\n%s", name, err, out)
		}
		return err
	}
	data := filepath.Join(pgDir, "data")
	if run("initdb", "-D", data, "-A", "trust", "-U", "vt") != nil {
		pgSkip = pgReason
		return
	}
	if run("pg_ctl", "-D", data, "-o", fmt.Sprintf("-p %d -k %s -c listen_addresses=127.0.0.1 -c fsync=off -c max_connections=200", pgPort, pgDir),
		"-l", filepath.Join(pgDir, "pg.log"), "-w", "start") != nil {
		pgSkip = pgReason
		return
	}
	watchPG(data)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, pgDSN("postgres"))
	if err != nil {
		pgSkip = err.Error()
		return
	}
	pgAdmin = admin
	if _, err := admin.Exec(ctx, `CREATE DATABASE tpl`); err != nil {
		pgSkip = err.Error()
		return
	}
	psql := filepath.Join(pgBin, "psql")
	if _, err := os.Stat(psql); err != nil {
		psql = "psql"
	}
	if out, err := exec.Command(psql, "-h", "127.0.0.1", "-p", fmt.Sprint(pgPort), "-U", "vt", "tpl", "-v", "ON_ERROR_STOP=1", "-q",
		"-f", "../../../db/schema.sql").CombinedOutput(); err != nil {
		pgSkip = fmt.Sprintf("nap schema.sql: %v\n%s", err, out)
	}
}

func pgDSN(name string) string {
	return fmt.Sprintf("postgres://vt@127.0.0.1:%d/%s?sslmode=disable", pgPort, name)
}

func stopPG() {
	if pgAdmin != nil {
		pgAdmin.Close()
	}
	if pgDir != "" && pgBin != "" {
		_ = exec.Command(filepath.Join(pgBin, "pg_ctl"), "-D", filepath.Join(pgDir, "data"), "-m", "immediate", "stop").Run()
		_ = os.RemoveAll(pgDir)
	}
}

// watchPG chay mot tien trinh giam sat tach phien: khi tien trinh test chet (ke ca panic o goroutine cua ca kiem,
// khi do defer cua TestMain khong chay, hoac bi SIGKILL) no dung Postgres tam va xoa thu muc. Tien trinh nay khong
// giu stdout/stderr cua `go test`.
func watchPG(data string) {
	script := `while kill -0 "$1" 2>/dev/null; do sleep 0.5; done; "$2" -D "$3" -m immediate stop >/dev/null 2>&1; rm -rf "$4"`
	c := exec.Command("sh", "-c", script, "sh", fmt.Sprint(os.Getpid()), filepath.Join(pgBin, "pg_ctl"), data, pgDir)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if c.Start() == nil {
		_ = c.Process.Release()
	}
}

func TestMain(m *testing.M) {
	code := 1
	defer func() {
		// panic ngay trong TestMain: don roi nem lai
		if r := recover(); r != nil {
			stopPG()
			panic(r)
		}
	}()
	code = m.Run()
	stopPG()
	os.Exit(code)
}

// testStore tra Store tren mot CSDL moi (nhan ban tu mau co schema.sql). SKIP neu may khong co Postgres.
func testStore(t *testing.T) *services.Store {
	t.Helper()
	pgOnce.Do(startPG)
	if pgSkip != "" {
		t.Skip("khong co CSDL thu: " + pgSkip)
	}
	ctx := context.Background()
	name := fmt.Sprintf("t%d", pgDBSeq.Add(1))
	pgMu.Lock()
	_, err := pgAdmin.Exec(ctx, `CREATE DATABASE `+name+` TEMPLATE tpl`)
	pgMu.Unlock()
	if err != nil {
		t.Fatalf("khong tao duoc CSDL thu: %v", err)
	}
	d, err := db.Open(ctx, pgDSN(name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Pool.Close() })
	_ = time.Now
	return services.NewStore(d)
}
