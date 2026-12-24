import { useRef, useState } from "react";
import type { ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ApiError, api, session, type MetricsRange, type MetricsResponse } from "../../lib/api";
import {
  ERROR_KINDS, EVENT_KEYS, GROUP_MINUTES, RANGE_LABEL, SLOW_MS, SMALL_SAMPLE,
  alertHealth, chainHealth, clockVn, dateTimeVn, dateVn, dayLabel, dbHealth, fillDays, fillTimeline, formatMs,
  formatNumber, formatPercent, gasHealth, groupPoints, isRange, niceMax, rate, type ErrorKind, type Health, type Tone,
} from "../../lib/metrics";
import { Alert, Empty, Spinner } from "../../components/ui";
import { IconAlert, IconCheck, IconCross, IconInfo } from "../../components/icons";
import { ChartCard } from "../../components/charts/ChartCard";
import { TipRow } from "../../components/charts/Plot";
import { ColumnChart, LineChart } from "../../components/charts/TimeCharts";
import { SmallMultiples } from "../../components/charts/SmallMultiples";

const RANGES = (["15m", "1h", "24h", "7d", "30d"] as const).map((id) => ({ id, label: RANGE_LABEL[id] }));
const KINDS = (["server", "limited", "client", "chain"] as const).map((id) => ({ id, label: ERROR_KINDS[id].label }));

const EVENT_NAMES: Record<(typeof EVENT_KEYS)[number], string> = {
  registered: "Đăng ký", issued: "Cấp", revoked: "Thu hồi", verified: "Xác minh", gasDrips: "Cấp phí",
};

/** Giám sát: nhìn một màn hình là biết hệ thống có ổn không. */
export default function MonitorTab() {
  const [params, setParams] = useSearchParams();
  const requested = params.get("range");
  const range: MetricsRange = isRange(requested) ? requested : "24h";
  // Khoảng ghi vào URL (như `?tab=`) để gửi được đường dẫn đúng khoảng đang xem.
  const setRange = (id: MetricsRange) => {
    const next = new URLSearchParams(params);
    next.set("range", id);
    setParams(next, { replace: true });
  };
  const q = useQuery({
    queryKey: ["admin", "metrics", range],
    queryFn: () => api.get<MetricsResponse>(`/admin/metrics?range=${range}`),
    enabled: Boolean(session.get()),
    // react-query tự dừng hẹn giờ khi tab trình duyệt bị ẩn (refetchIntervalInBackground mặc định false).
    refetchInterval: range === "15m" ? 15_000 : 60_000,
  });
  // Giữ số lần đọc được gần nhất: đổi khoảng hoặc làm mới hỏng vẫn còn số cũ để xem, kèm khoảng của chính nó.
  const last = useRef<{ range: MetricsRange; data: MetricsResponse }>();
  if (q.data) last.current = { range, data: q.data };
  const shown = last.current;
  const failure = q.isError && (
    <Alert tone={shown ? "warn" : "bad"} title={shown ? "Không cập nhật được, số liệu đã cũ" : "Không tải được số liệu"}>
      {shown
        ? `Đang hiện số liệu ${RANGE_LABEL[shown.range]}, đọc lúc ${dateTimeVn(shown.data.generatedAt)}.`
        // Lỗi mạng của trình duyệt là tiếng Anh thô; chỉ thông điệp từ dịch vụ mới hiện nguyên.
        : q.error instanceof ApiError ? q.error.message : "Không kết nối được dịch vụ, hãy thử lại."}
      <div className="mt-2">
        <button type="button" className="btn-secondary" onClick={() => void q.refetch()}>Thử lại</button>
      </div>
    </Alert>
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Choices label="Khoảng thời gian" items={RANGES} value={range} onChange={setRange} />
        {shown && (
          <p className="text-sm text-muted">
            Cập nhật lúc {clockVn(shown.data.generatedAt)} (giờ Việt Nam)
            <SinceNote range={shown.range} data={shown.data} />
          </p>
        )}
      </div>

      {/* Vùng status luôn có sẵn để trình đọc màn hình nghe được cảnh báo chèn vào sau. */}
      <div role="status">{shown && failure}</div>
      {!shown && failure}

      {!shown ? (q.isError ? null : <Spinner label="Đang tải số đo…" />) : (
        <div className={shown.range !== range ? "space-y-4 opacity-60" : "space-y-4"}>
          {shown.data.now && <Tiles range={shown.range} data={shown.data} />}
          <Charts range={shown.range} data={shown.data} />
        </div>
      )}
    </div>
  );
}

/** Nhóm nút chọn một trong nhiều. */
function Choices<T extends string>({ label, items, value, onChange }: {
  label: string; items: { id: T; label: string }[]; value: T; onChange: (id: T) => void;
}) {
  return (
    <div className="flex flex-wrap gap-1" role="group" aria-label={label}>
      {items.map((it) => (
        <button key={it.id} type="button" aria-pressed={value === it.id} onClick={() => onChange(it.id)}
          className={`min-h-[44px] rounded-ctrl border px-3 text-sm ${
            value === it.id ? "border-primary bg-primary-soft text-primary font-semibold" : "border-pencil bg-sheet text-ink-2"
          }`}>
          {it.label}
        </button>
      ))}
    </div>
  );
}

/** Số đo bắt đầu muộn hơn đầu khoảng thì nói ra, kẻo đoạn trống bị hiểu là không ai dùng. */
function SinceNote({ range, data }: { range: MetricsRange; data: MetricsResponse }) {
  if (data.status === "unavailable" || !data.since || !(Date.parse(data.since) > Date.parse(data.from))) return null;
  const short = range === "15m" || range === "1h";
  return <span className="block text-xs">Có số đo từ {clockVn(data.since)}{short ? "" : ` ngày ${dateVn(data.since)}`}</span>;
}

const TONE: Record<Tone, { cls: string; Icon: typeof IconCheck }> = {
  ok: { cls: "bg-success-soft text-success", Icon: IconCheck },
  warn: { cls: "bg-warning-soft text-warning", Icon: IconAlert },
  bad: { cls: "bg-son-tint text-son", Icon: IconCross },
  muted: { cls: "bg-tint text-muted", Icon: IconInfo },
};

/** Cuộn tới dải cảnh báo lô lạ của trang đang mở (Quản trị hoặc Hội đồng). */
function showAlerts() {
  const el = document.getElementById("canh-bao");
  el?.scrollIntoView({ block: "start" });
  el?.focus({ preventScroll: true });
}

function Tiles({ range, data }: { range: MetricsRange; data: MetricsResponse }) {
  const { now, totals } = data;
  const open = now.openAlerts;
  // Chưa có bảng số đo thì không có tổng theo khoảng: chỉ còn số 15 phút gần nhất của `now`.
  const noTable = data.status === "unavailable";
  return (
    <ul className="grid grid-cols-2 lg:grid-cols-4 gap-3">
      <Tile title="Nút chuỗi"
        health={chainHealth(now.chain, noTable ? now.chain : { calls: totals?.chainCalls ?? 0, errors: totals?.chainErrors ?? 0 }, noTable ? "15m" : range)} />
      <Tile title="Cơ sở dữ liệu" health={dbHealth(now.db)} />
      <Tile title="Vòi phí" health={gasHealth(now.gasTap)} />
      <Tile title="Lô lạ" health={alertHealth(open)}
        action={open ? <button type="button" className="link text-sm min-h-[44px]" onClick={showAlerts}>Xem phần cảnh báo</button> : undefined} />
    </ul>
  );
}

function Tile({ title, health, action }: { title: string; health: Health; action?: ReactNode }) {
  const { cls, Icon } = TONE[health.tone];
  return (
    <li className="sheet p-4 min-w-0">
      <p className="text-sm text-muted">{title}</p>
      <p className={`mt-1 chip inline-flex items-center gap-1.5 ${cls}`}><Icon />{health.text}</p>
      {action ?? <p className="mt-2 text-xs text-muted">{health.detail}</p>}
    </li>
  );
}

function Charts({ range, data }: { range: MetricsRange; data: MetricsResponse }) {
  const [kind, setKind] = useState<ErrorKind>("server");
  const days = fillDays(data.events ?? [], range, data.generatedAt);
  // Sự kiện đọc từ bảng khác với số đo, nên vẫn xem được khi thiếu bảng số đo.
  const eventsCard = (
    <ChartCard title="Sự kiện chính theo ngày"
      note={days.length ? `Theo ngày, từ ${dayLabel(days[0]!.day)} đến ${dayLabel(days[days.length - 1]!.day)} (${days.length} ngày).` : undefined}
      table={{
        head: ["Ngày", ...EVENT_KEYS.map((k) => EVENT_NAMES[k])],
        rows: days.map((d) => [dayLabel(d.day), ...EVENT_KEYS.map((k) => formatNumber(d[k]))]),
      }}>
      {days.length === 0 ? <p className="text-sm text-muted">Chưa có sự kiện.</p> : (
        <SmallMultiples label="Số sự kiện theo ngày" xLabels={days.map((d) => dayLabel(d.day))}
          rows={EVENT_KEYS.map((k) => ({ key: k, name: EVENT_NAMES[k], values: days.map((d) => d[k]) }))}
          tooltip={(i) => (
            <>
              <p>Ngày {dayLabel(days[i]!.day)}</p>
              {EVENT_KEYS.map((k) => <TipRow key={k} value={formatNumber(days[i]![k])} label={EVENT_NAMES[k].toLowerCase()} />)}
            </>
          )} />
      )}
    </ChartCard>
  );
  if (data.status === "unavailable") {
    return (
      <>
        <Empty title="Chưa có bảng số đo" />
        {data.events?.length ? eventsCard : null}
      </>
    );
  }
  if (!data.points?.length && !data.events?.length) return <Empty title="Chưa có số đo trong khoảng này" />;

  const points = fillTimeline(data.points ?? [], data.bucketMinutes, range, data.to);
  const sum = data.totals;
  const groups = groupPoints(points, GROUP_MINUTES[range]);
  const axisTime = range === "7d" || range === "30d" ? dateVn : clockVn;
  const xGroups = groups.map((p) => axisTime(p.at));
  const { unit, part, whole } = ERROR_KINDS[kind];
  const errorRates = groups.map((p) => rate(p[part], p[whole]));
  const p95 = points.map((p) => p.p95Ms);
  const gapNote = "Ô trống: không có lượt gọi hoặc dịch vụ đang ngủ.";

  return (
    <div className="grid lg:grid-cols-2 gap-4 items-start">
      <ChartCard title="Lưu lượng" total={formatNumber(sum.requests)}
        totalNote={`yêu cầu, lúc đông nhất ${formatNumber(sum.peakWallets)} ví hoạt động`} note={gapNote}
        table={{
          head: ["Từ lúc", "Yêu cầu", "Ví hoạt động"],
          rows: groups.map((p) => [dateTimeVn(p.at), formatNumber(p.requests), formatNumber(p.activeWallets)]),
        }}>
        <ColumnChart label="Số yêu cầu theo thời gian" values={groups.map((p) => p.requests)} xLabels={xGroups}
          max={niceMax(Math.max(0, ...groups.map((p) => p.requests)), 2)}
          tooltip={(i) => {
            const p = groups[i]!;
            return (
              <>
                <p>Từ {dateTimeVn(p.at)}</p>
                <TipRow value={formatNumber(p.requests)} label="yêu cầu" />
                <TipRow value={formatNumber(p.activeWallets)} label="ví hoạt động" />
              </>
            );
          }} />
      </ChartCard>

      <ChartCard title="Tỉ lệ lỗi" controls={<Choices label="Loại lỗi" items={KINDS} value={kind} onChange={setKind} />}
        total={formatPercent(rate(sum[part], sum[whole]))}
        totalNote={`(${formatNumber(sum[part])} trên ${formatNumber(sum[whole])} ${unit})`}
        note={`Vòng rỗng: dưới ${SMALL_SAMPLE} ${unit}, tỉ lệ dễ dao động.`}
        table={{
          head: ["Từ lúc", "Yêu cầu", "5xx", "429", "4xx", "Lời gọi chuỗi", "Lỗi chuỗi"],
          rows: groups.map((p) => [
            dateTimeVn(p.at),
            ...[p.requests, p.serverErrors, p.limited, p.clientErrors, p.chainCalls, p.chainErrors].map(formatNumber),
          ]),
        }}>
        <LineChart label={`Tỉ lệ lỗi ${ERROR_KINDS[kind].label} theo thời gian, phần trăm`} tone="son" unit="%"
          values={errorRates} xLabels={xGroups}
          max={niceMax(Math.max(0, ...errorRates.map((v) => v ?? 0)), 1)}
          hollow={groups.map((p) => p[whole] < SMALL_SAMPLE)}
          tooltip={(i) => {
            const p = groups[i]!;
            return (
              <>
                <p>Từ {dateTimeVn(p.at)}</p>
                {p[whole]
                  ? <TipRow value={formatPercent(errorRates[i]!)} label={`(${formatNumber(p[part])}/${formatNumber(p[whole])} ${unit})`} />
                  : <p>Không có {unit}</p>}
                {p[whole] > 0 && p[whole] < SMALL_SAMPLE && <p>Mẫu nhỏ, tỉ lệ dễ dao động</p>}
                {kind === "server" && (
                  <>
                    <TipRow value={formatNumber(p.limited)} label="bị hạn mức chặn" />
                    <TipRow value={formatNumber(p.clientErrors)} label="lỗi 4xx" />
                  </>
                )}
              </>
            );
          }} />
      </ChartCard>

      <ChartCard title="Thời gian phản hồi (p95)" total={formatMs(sum.p95Ms)} totalNote="p95 cả khoảng" note={gapNote}
        table={{
          head: ["Từ lúc", "p95", "p50"],
          rows: points.map((p) => [dateTimeVn(p.at), formatMs(p.p95Ms), formatMs(p.p50Ms)]),
        }}>
        <LineChart label="Thời gian phản hồi p95 theo thời gian, mili giây" tone="primary" values={p95}
          xLabels={points.map((p) => axisTime(p.at))}
          max={niceMax(Math.max(0, ...p95.map((v) => v ?? 0)), SLOW_MS * 1.2)}
          threshold={{ value: SLOW_MS, label: `Ngưỡng ${formatMs(SLOW_MS)}` }}
          tooltip={(i) => {
            const p = points[i]!;
            return (
              <>
                <p>Từ {dateTimeVn(p.at)}</p>
                {p.p95Ms == null ? <p>Không có số đo</p> : <TipRow value={formatMs(p.p95Ms)} label="p95" />}
                {p.p50Ms != null && <TipRow value={formatMs(p.p50Ms)} label="p50" />}
              </>
            );
          }} />
      </ChartCard>

      {eventsCard}
    </div>
  );
}
