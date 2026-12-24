import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, type ResolvedDid } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useChainTx, useMe } from "../hooks/useChain";
import { ENTRY, VIEW, accountAuthKey, view, bytesArg, hashArg, u64Arg } from "../lib/chain";
import { addressFromPublicKeyHex, sha3_256Hex } from "../lib/wallet";
import {
  buildDidDocument, didDocumentKey, didUpdateGuards, normAddress, readRoleRecord, type DidProfile,
} from "../lib/didProfile";
import { Alert, Mono, Badge, Row, roleLabel } from "./ui";
import TxProgress, { SignSheet } from "./ChainTx";
import DidProfileView, { IpfsLink, fmtTime, useProfileState, useSelfDid } from "./DidProfileView";

/**
 * Đăng ký danh tính DID — TỰ KÝ, không dán mã giao dịch.
 *
 * Đây là bước đầu tiên bắt buộc của mọi tài khoản: hợp đồng đòi DID đang hoạt
 * động ở hầu hết các hàm. `issue_vc` kiểm DID của **cả** issuer lẫn người nhận,
 * `approve_issuer` kiểm DID của người được cấp quyền, còn mọi hàm admin đều
 * kiểm DID của người gọi. Chưa có DID thì bấm gì cũng hỏng.
 *
 * Trình tự: dựng DID Document → ghim IPFS lấy CID → ví ký `register_did` →
 * chờ chuỗi xác nhận → gửi mã giao dịch thật cho backend ghi chỉ mục.
 */
export default function DidCard() {
  const { wallet } = useWallet();
  const me = useMe();
  const qc = useQueryClient();
  const tx = useChainTx();

  const existing = useSelfDid();
  const st = useProfileState();
  // Ô tên/mã do người dùng sửa; chưa sửa (undefined) thì dùng giá trị điền sẵn từ chuỗi.
  const [nameIn, setNameIn] = useState<string | undefined>(undefined);
  const [codeIn, setCodeIn] = useState<string | undefined>(undefined);
  const [formErr, setFormErr] = useState("");
  const [lastOp, setLastOp] = useState<"register" | "update" | "key">("register");

  if (!wallet) return null;

  const onChainOk = me.data?.onChain.hasActiveDid ?? false;
  const registered = Boolean(existing.data) || onChainOk;
  // Đọc từ tài liệu chứ không từ việc vừa bấm đổi khoá: đứt giữa hai giao dịch thì lần sau mở trang vẫn thấy việc còn lại.
  const docKey = didDocumentKey(existing.data?.document);
  const staleKey = st.live && existing.data?.status === "active" && docKey !== null && docKey !== wallet.publicKeyHex.slice(2);

  async function register() {
    if (!wallet) return;
    setLastOp("register");
    const doc = buildDidDocument({ did: wallet.did, publicKeyHex: wallet.publicKeyHex });

    // Hash phải tính trên chính đối tượng sẽ ghim, bằng đúng phép tuần tự hoá
    // tất định mà backend dùng — lệch một khoảng trắng là hỏng bước toàn vẹn.
    const documentHash = sha3_256Hex(doc);
    let cid = "";

    await tx.run({
      fn: ENTRY.registerDid,
      // Ghim IPFS nằm trong bước chuẩn bị để lỗi ghim cũng hiện ngay tại thẻ này.
      args: async () => {
        const pinned = await api.post<{ cid: string }>("/ipfs/pin", {
          json: doc,
          name: `did-${wallet.address.slice(0, 10)}`,
        });
        cid = pinned.cid;
        return [bytesArg(wallet.did), bytesArg(cid), hashArg(documentHash)];
      },
      index: async (out) =>
        api.post("/did/save", {
          did: wallet.did,
          documentCid: cid,
          documentHash,
          docJson: doc,
          txHash: out.hash,
        }),
    });

    qc.invalidateQueries({ queryKey: ["did"] });
    qc.invalidateQueries({ queryKey: ["me"] });
  }

  /**
   * Ghi hồ sơ (tên, mã, quyền được cấp) vào tài liệu DID: dựng bản mới từ bản hiện hành →
   * ghim → ví ký update_did_document với version đọc lại từ chuỗi ngay trước khi ký → chỉ mục.
   */
  async function updateProfile() {
    if (!wallet || !st.profile) return;
    const base = st.profile;
    const name = (nameIn ?? base.name ?? "").trim();
    const code = (codeIn ?? base.code ?? "").trim();
    if (!name) { setFormErr("Hãy nhập tên đơn vị hoặc tên hiển thị."); return; }
    setFormErr("");
    // Quyền chỉ lấy từ chuỗi; tên/mã là hai trường duy nhất người dùng sửa. Bỏ khoá khi rỗng.
    const profile: DidProfile = {
      name,
      ...(code ? { code } : {}),
      role: base.role,
      grantedBy: base.grantedBy,
      grantedByRole: base.grantedByRole,
      grantedAt: base.grantedAt,
      roleVersion: base.roleVersion,
      ...(base.approvalCid ? { approvalCid: base.approvalCid } : {}),
    };
    await pushDocument("update", profile, base);
  }

  /** `profile` null: giữ hồ sơ đang có trong tài liệu, chỉ thay khoá ví (vừa đổi khoá). */
  async function pushDocument(op: "update" | "key", profile: DidProfile | null, base: DidProfile | null) {
    if (!wallet) return;
    setLastOp(op);
    let doc: Record<string, unknown> = {};
    let documentHash = "";
    let cid = "";
    let version = 0;

    const r = await tx.run({
      fn: ENTRY.updateDid,
      args: async () => {
        // Đọc lại ngay trước khi ký: tài liệu hiện hành, version trên chuỗi, quyền chưa đổi.
        const fresh = await api.getAnonymous<ResolvedDid>(`/did/by-address/${wallet.address}`);
        const rec = base ? await readRoleRecord(wallet.address) : null;
        // Tài liệu ghi khoá khác khoá ví: chỉ thay khi chuỗi nói khoá ví là khoá hiện hành.
        const replaces = didDocumentKey(fresh.document) !== wallet.publicKeyHex.slice(2);
        const current = replaces && await accountAuthKey(normAddress(wallet.address)) === addressFromPublicKeyHex(wallet.publicKeyHex);
        const guard = didUpdateGuards(fresh, wallet.publicKeyHex, rec, base, current);
        if (guard) throw new Error(guard);
        const prev = fresh.document as Record<string, unknown>;
        const own = await view<unknown[]>(VIEW.getDidByOwner, [normAddress(wallet.address)]);
        const ver = Number((own?.[0] as { version?: unknown } | undefined)?.version);
        if (!Number.isSafeInteger(ver) || ver < 1) throw new Error("Không đọc được phiên bản DID trên chuỗi.");
        version = ver;

        doc = buildDidDocument({ did: wallet.did, publicKeyHex: wallet.publicKeyHex, prev,
          profile: profile ?? (prev["vnu:profile"] as DidProfile | undefined) });
        documentHash = sha3_256Hex(doc);
        const pinned = await api.post<{ cid: string }>("/ipfs/pin", {
          json: doc,
          name: `did-${wallet.address.slice(0, 10)}`,
        });
        cid = pinned.cid;
        return [bytesArg(cid), hashArg(documentHash), u64Arg(version)];
      },
      index: async (out) =>
        api.post("/did/update", {
          did: wallet.did,
          documentCid: cid,
          documentHash,
          docJson: doc,
          txHash: out.hash,
          expectedVersion: version,
        }),
    });

    if (r !== undefined) {
      setNameIn(undefined);
      setCodeIn(undefined);
      qc.invalidateQueries({ queryKey: ["did"] });
      qc.invalidateQueries({ queryKey: ["me"] });
    }
  }

  return (
    <SignSheet tx={tx}>
      <div className="space-y-3">
        <div>
          <h2 className="text-lg font-semibold">Danh tính trên chuỗi (DID)</h2>
          <p className="text-muted max-w-prose mt-1">
            Định danh của bạn trên chuỗi. Mọi thao tác khác đều yêu cầu DID còn hoạt động.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Mono value={wallet.did} />
          {registered
            ? <Badge tone="ok">Đã đăng ký</Badge>
            : <Badge tone="warn">Chưa đăng ký</Badge>}
          {registered && (onChainOk
            ? <Badge tone="info">Đang hoạt động trên chuỗi</Badge>
            : <Badge tone="muted">Chưa thấy trên chuỗi</Badge>)}
        </div>

        {existing.data && (
          <dl className="grid sm:grid-cols-2 gap-x-6 gap-y-3 text-sm">
            <div>
              <dt className="label">Mã nội dung tài liệu (CID)</dt>
              <dd className="inline-flex flex-wrap items-center gap-2">
                <Mono value={existing.data.documentCid} />
                {existing.data.documentCid && <IpfsLink cid={existing.data.documentCid} />}
              </dd>
            </div>
            <div>
              <dt className="label">Toàn vẹn nội dung</dt>
              <dd>
                {existing.data.integrityOk === null
                  ? <Badge tone="muted">Chưa kiểm được</Badge>
                  : existing.data.integrityOk
                    ? <Badge tone="ok">Khớp bản ghi trên chuỗi</Badge>
                    : <Badge tone="bad">Nội dung đã bị sửa</Badge>}
              </dd>
            </div>
          </dl>
        )}

        {existing.data && <DidProfileView document={existing.data.document} did={existing.data.did} />}

        {staleKey && (
          <div className="rounded-sheet border border-rule p-4 space-y-3">
            <h3 className="text-base font-semibold">Tài liệu DID còn ghi khoá cũ</h3>
            <p className="text-sm text-muted max-w-prose">
              Ví đã đổi khoá nhưng tài liệu DID chưa ghi khoá mới. Ví và văn bằng vẫn dùng được; cập nhật để bên ngoài đọc tài liệu DID thấy đúng khoá.
            </p>
            <button className="btn-primary" type="button" disabled={tx.busy} onClick={() => void pushDocument("key", null, null)}>
              {tx.busy ? tx.label : "Ký và ghi khoá mới vào tài liệu DID"}
            </button>
          </div>
        )}

        {existing.data && st.live && st.needsUpdate && st.profile && (
          <div className="rounded-sheet border border-rule p-4 space-y-3">
            <h3 className="text-base font-semibold">Cập nhật hồ sơ DID</h3>
            <p className="text-sm text-muted max-w-prose">
              Bạn vừa được cấp quyền {roleLabel(st.profile.role)} bởi{" "}
              <span className="hex">{`${st.profile.grantedBy.slice(0, 10)}…${st.profile.grantedBy.slice(-8)}`}</span>{" "}
              — hồ sơ DID chưa ghi. Ghi lại để người xác minh thấy tên và quyền của bạn.
            </p>
            <div className="grid sm:grid-cols-2 gap-3">
              <div>
                <label className="label" htmlFor="did-profile-name">Tên</label>
                <input id="did-profile-name" className="input" value={nameIn ?? st.profile.name ?? ""}
                  onChange={(e) => setNameIn(e.target.value)} />
              </div>
              <div>
                <label className="label" htmlFor="did-profile-code">Mã (nếu có)</label>
                <input id="did-profile-code" className="input" value={codeIn ?? st.profile.code ?? ""}
                  onChange={(e) => setCodeIn(e.target.value)} />
              </div>
            </div>
            <dl className="space-y-3">
              <Row label="Vai trò">{roleLabel(st.profile.role)}</Row>
              <Row label="Được cấp bởi">
                <span className="inline-flex flex-wrap items-center gap-2">
                  <Mono value={st.profile.grantedBy} />
                  <span className="text-sm text-muted">({roleLabel(st.profile.grantedByRole)})</span>
                </span>
              </Row>
              <Row label="Thời điểm cấp">{fmtTime(st.profile.grantedAt)}</Row>
              {st.profile.approvalCid && (
                <Row label="Chứng thư phê duyệt">
                  <span className="inline-flex flex-wrap items-center gap-2"><Mono value={st.profile.approvalCid} /><IpfsLink cid={st.profile.approvalCid} /></span>
                </Row>
              )}
            </dl>
            {formErr && <Alert tone="bad">{formErr}</Alert>}
            <button className="btn-primary" type="button" disabled={tx.busy}
              onClick={() => void updateProfile()}>
              {tx.busy ? tx.label : "Cập nhật hồ sơ DID"}
            </button>
          </div>
        )}

        {!registered && (
          <>
            <Alert tone="info">
              Ký một giao dịch để ghi danh tính này lên sổ đăng ký. Chỉ cần làm một lần.
            </Alert>
            <button className="btn-primary" type="button" disabled={tx.busy}
              onClick={() => void register()}>
              {tx.busy ? tx.label : "Ký và đăng ký DID"}
            </button>
          </>
        )}

        <TxProgress tx={tx} okTitle={lastOp === "key" ? "Tài liệu DID đã ghi khoá mới" : lastOp === "update" ? "Đã cập nhật hồ sơ DID" : "Đã đăng ký DID"} />
      </div>
    </SignSheet>
  );
}
