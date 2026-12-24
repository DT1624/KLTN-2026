import { useId } from "react";
import { GPA_COMMIT, gpaMarkOf, thresholdOf } from "../lib/catalog";
import { attributeNames, disclosedSubject, isSelective, selectDisclosures } from "../lib/selectiveDisclosure";
import { attributeText, fieldLabel, subjectView } from "../lib/vcDisplay";
import CredentialFields from "./CredentialFields";
import { Badge } from "./ui";

/**
 * Chọn thuộc tính được tiết lộ của MỘT văn bằng, kèm phần xem trước đúng nội dung bên nhận sẽ thấy.
 * `vc` là bản đầy đủ lấy từ két; nơi gọi giữ danh sách tên đã chọn và tự dựng bản chia sẻ bằng `selectDisclosures`.
 * `requested`: tên thuộc tính bên xác minh hỏi (trả lời yêu cầu xác minh); chỉ đánh dấu; tích sẵn hay không do nơi gọi quyết định qua `selected`.
 */
export default function DisclosurePicker({ vc, title, selected, onChange, requested = [] }: {
  vc: Record<string, unknown>; title: string; selected: string[]; onChange: (names: string[]) => void; requested?: string[];
}) {
  const headId = useId();
  const full = subjectView(vc);
  const names = attributeNames(vc);
  const asked = names.filter((n) => requested.includes(n));
  const missing = isSelective(vc) ? requested.filter((n) => !names.includes(n)) : [];
  const subj = disclosedSubject(vc);
  const manyClaims = !selected.includes("vnu:classification") && selected.filter(thresholdOf).length > 1;
  // Mục khẳng định và cam kết bị subjectView bỏ khỏi dòng khi có giá trị thật, nên đọc thẳng từ chủ thể.
  const valueOf = (n: string) => (thresholdOf(n) || gpaMarkOf(n) !== null || n === GPA_COMMIT ? attributeText(n, subj[n]) : n === "vnu:courses" ? `${full.courses.length} học phần` : full.rows.find((r) => r.key === n)?.value ?? "");
  // Giữ thứ tự của văn bằng, không theo thứ tự bấm.
  const toggle = (n: string, on: boolean) => onChange(names.filter((x) => (x === n ? on : selected.includes(x))));

  return (
    <section aria-labelledby={headId} className="rounded-sheet border border-rule p-4">
      <h3 id={headId} className="text-base font-semibold">{title}</h3>
      {isSelective(vc) ? (
        <>
          <p className="mt-1 text-sm text-muted">Chỉ thuộc tính bạn đánh dấu mới được gửi đi.</p>
          <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
            {asked.length > 0 && (
              <button type="button" className="link text-sm" onClick={() => onChange(asked)}>Chọn phần được hỏi</button>
            )}
            <button type="button" className="link text-sm" onClick={() => onChange(names)}>Chọn tất cả thuộc tính</button>
            <button type="button" className="link text-sm" onClick={() => onChange([])}>Bỏ chọn hết</button>
          </div>
          <ul className="mt-3 space-y-2">
            {names.map((n) => (
              <li key={n}>
                <label className="flex items-start gap-3">
                  <input type="checkbox" className="w-5 h-5 mt-0.5 shrink-0" checked={selected.includes(n)}
                    onChange={(e) => toggle(n, e.target.checked)} />
                  <span className="min-w-0 break-words">
                    <span className="font-semibold">{fieldLabel(n)}</span>
                    {asked.includes(n) && <span className="ml-2"><Badge tone="info">Được hỏi</Badge></span>}
                    <span className="block text-sm text-muted">{valueOf(n)}</span>
                  </span>
                </label>
              </li>
            ))}
          </ul>
          {manyClaims && (
            <p className="mt-3 text-sm text-son">Bạn đang đưa nhiều mức xếp loại cùng lúc. Bên nhận ghép lại có thể suy ra xếp loại thật; nên chỉ đưa mức được hỏi.</p>
          )}
          {missing.length > 0 && (
            <p className="mt-3 text-sm text-son">Văn bằng này không có thuộc tính được hỏi: {missing.map(fieldLabel).join(", ")}.</p>
          )}
        </>
      ) : (
        <p className="mt-1 text-sm text-son">
          Văn bằng cấp theo dạng cũ: phải đưa cả văn bằng, không giấu được thuộc tính nào.
        </p>
      )}
      <div className="mt-4 border-t border-rule pt-3" role="group" aria-label={`Bên nhận sẽ thấy: ${title}`}>
        <p className="text-sm font-semibold">Bên nhận sẽ thấy</p>
        <p className="mt-1 mb-2 text-sm text-muted">Loại văn bằng, đơn vị cấp, thời hạn, trạng thái và DID của bạn.</p>
        <CredentialFields vc={selectDisclosures(vc, selected)} />
      </div>
    </section>
  );
}
