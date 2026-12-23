/**
 * Hội đồng gốc: phần ĐỌC CHUỖI (view của `0x1::multisig_account`) và tên hàm ghi của framework.
 * Phần thuần (mẫu, giải mã, đếm phiếu) ở `council.ts`.
 */
import { CHAIN, VIEW, view } from "./chain";
import { assertQueueConsistent, parseQueue, type QueueItem } from "./council";
import { normalizeAddress } from "./bcs";

/** Hàm ghi của framework (0x1), khớp ENTRY_PARAMS ở bcs.ts. */
export const MS_ENTRY = {
  create: "0x1::multisig_account::create_transaction",
  approve: "0x1::multisig_account::approve_transaction",
  reject: "0x1::multisig_account::reject_transaction",
  removeRejected: "0x1::multisig_account::execute_rejected_transaction",
} as const;

export interface Members { owners: string[]; threshold: number }

/** Thành viên + ngưỡng của một multisig (dùng khi chưa có trong GET /authority/root, vd. hội đồng mới đang được đề cử). */
export async function readMembers(multisig: string): Promise<Members> {
  const [o, t] = await Promise.all([
    view<unknown[]>(VIEW.multisigOwners, [multisig]),
    view<unknown[]>(VIEW.multisigThreshold, [multisig]),
  ]);
  const owners = o[0];
  if (!Array.isArray(owners)) throw new Error("Không đọc được thành viên của hội đồng");
  const threshold = Number(t[0]);
  if (!Number.isInteger(threshold) || threshold < 1) throw new Error("Không đọc được ngưỡng của hội đồng");
  return { owners: owners.map((x) => normalizeAddress(x)), threshold };
}

export interface CouncilQueue {
  items: QueueItem[];
  /** Chuỗi báo đề xuất đầu hàng đủ phiếu thuận (chưa tính phiếu của người thực thi); null nếu hàng đợi rỗng. */
  headReady: boolean | null;
}

/**
 * Hàng đợi đề xuất: next_sequence_number, last_resolved_sequence_number, get_pending_transactions (3 lời gọi song song) rồi
 * can_be_executed cho ĐẦU HÀNG (chuỗi chỉ thực thi theo thứ tự nên các đề xuất sau không cần hỏi). Số lời gọi không tăng theo số đề xuất.
 */
export async function readQueue(multisig: string): Promise<CouncilQueue> {
  const [n, l, p] = await Promise.all([
    view<unknown[]>(VIEW.multisigNextSequence, [multisig]),
    view<unknown[]>(VIEW.multisigLastResolved, [multisig]),
    view<unknown[]>(VIEW.multisigPending, [multisig]),
  ]);
  const next = Number(n[0]);
  const last = Number(l[0]);
  if (!Number.isInteger(next) || !Number.isInteger(last)) throw new Error("Không đọc được số thứ tự đề xuất");
  const items = parseQueue(p[0], last, CHAIN.contract);
  assertQueueConsistent(items.length, last, next);
  const head = items[0];
  let headReady: boolean | null = null;
  if (head) {
    const r = await view<unknown[]>(VIEW.multisigCanExecute, [multisig, String(head.seq)]);
    headReady = r[0] === true;
  }
  return { items, headReady };
}
