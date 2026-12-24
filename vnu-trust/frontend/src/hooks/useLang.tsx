import { createContext, useContext, useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";

export type Lang = "vi" | "en";
const LangContext = createContext<Lang>("vi");
const KEY = "vnu-trust-lang";

/** Ngôn ngữ lạ (hoặc không có) là `null`, nơi gọi dùng mặc định tiếng Việt. */
export const parseLang = (x: unknown): Lang | null => (x === "vi" || x === "en" ? x : null);
const stored = (): Lang | null => { try { return parseLang(localStorage.getItem(KEY)); } catch { return null; } };

/** Ngôn ngữ của trang: `?lang=` trong địa chỉ, rồi lựa chọn đã lưu trên máy, rồi tiếng Việt. */
export function useLangChoice(): [Lang, (l: Lang) => void] {
  const [params] = useSearchParams();
  const [picked, setPicked] = useState<Lang | null>(null);
  const raw = params.get("lang");
  const lang = picked ?? (raw !== null ? parseLang(raw) ?? "vi" : stored() ?? "vi");
  return [lang, (l) => { setPicked(l); try { localStorage.setItem(KEY, l); } catch { /* máy chặn lưu trữ: chỉ đổi cho lần này */ } }];
}

/** Bọc phần trang có bản dịch; ngoài khối này mọi thứ là tiếng Việt. */
export const LangProvider = ({ lang, children }: { lang: Lang; children: ReactNode }) => <LangContext.Provider value={lang}>{children}</LangContext.Provider>;

/** `t("tiếng Việt", "English")`: hai câu nằm cạnh nhau nên không thể thiếu một bản. `date`/`time` theo cách viết ngày của ngôn ngữ. */
export function useT() {
  const lang = useContext(LangContext);
  return useMemo(() => {
    const loc = lang === "en" ? "en-GB" : "vi-VN";
    return {
      lang,
      t: <T,>(vi: T, en: T): T => (lang === "en" ? en : vi),
      dateTime: (x: string | number | Date): string => new Date(x).toLocaleString(loc),
      date: (x: string | number | Date): string => new Date(x).toLocaleDateString(loc),
    };
  }, [lang]);
}
