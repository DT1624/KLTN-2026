import { useEffect, useRef, useState } from "react";
import { parseScannedShare } from "../lib/qrShare";
import { useT } from "../hooks/useLang";

// Kiểu BarcodeDetector khai báo cục bộ tối thiểu (lib DOM chưa có).
interface DetectedCode { rawValue: string }
interface BarcodeDetectorLike { detect(source: ImageBitmapSource): Promise<DetectedCode[]> }
interface BarcodeDetectorCtor {
  new (opts?: { formats?: string[] }): BarcodeDetectorLike;
  getSupportedFormats?: () => Promise<string[]>;
}

type Decoder = (source: HTMLVideoElement | ImageBitmap) => Promise<string | null>;

const SCAN_EVERY_MS = 250;
const MAX_SIDE = 1024;

/** Chọn bộ giải: BarcodeDetector nếu hỗ trợ 'qr_code', không thì jsQR (nạp động). */
async function makeDecoder(): Promise<Decoder> {
  const Ctor = (window as unknown as { BarcodeDetector?: BarcodeDetectorCtor }).BarcodeDetector;
  if (Ctor) {
    try {
      const formats = (await Ctor.getSupportedFormats?.()) ?? ["qr_code"];
      if (formats.includes("qr_code")) {
        const det = new Ctor({ formats: ["qr_code"] });
        return async (src) => {
          const codes = await det.detect(src);
          return codes[0]?.rawValue ?? null;
        };
      }
    } catch { /* rơi về jsQR */ }
  }
  const jsQR = (await import("jsqr")).default;
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  return async (src) => {
    if (!ctx) return null;
    const w = src instanceof HTMLVideoElement ? src.videoWidth : src.width;
    const h = src instanceof HTMLVideoElement ? src.videoHeight : src.height;
    if (!w || !h) return null;
    const scale = Math.min(1, MAX_SIDE / Math.max(w, h));
    canvas.width = Math.max(1, Math.round(w * scale));
    canvas.height = Math.max(1, Math.round(h * scale));
    ctx.drawImage(src, 0, 0, canvas.width, canvas.height);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    return jsQR(img.data, img.width, img.height)?.data ?? null;
  };
}

function cameraError(e: unknown): string {
  const name = e instanceof DOMException ? e.name : "";
  if (name === "NotAllowedError" || name === "SecurityError") {
    return "Trình duyệt đã từ chối quyền dùng camera. Hãy cho phép camera hoặc chọn ảnh mã QR.";
  }
  if (name === "NotFoundError" || name === "OverconstrainedError") {
    return "Không tìm thấy camera trên thiết bị này. Hãy chọn ảnh mã QR hoặc dán liên kết.";
  }
  return "Không mở được camera. Hãy chọn ảnh mã QR hoặc dán liên kết.";
}

const shareValue = (text: string): string => {
  const { token, key } = parseScannedShare(text, location.origin);
  return `${token}#k=${key}`;
};

/**
 * Hộp thoại quét mã QR; không điều hướng. `parse` đọc nội dung quét được (sai loại thì ném lỗi tiếng Việt), giá trị trả về đi
 * qua onResult; mặc định là liên kết chia sẻ, trả `<token>#k=<khoá>`.
 */
/** Câu tiếng Anh cho từng thông báo; lỗi do `parse` ném ra chỉ có tiếng Việt nên dùng câu chung. */
const SCAN_EN: Record<string, string> = {
  "Trình duyệt đã từ chối quyền dùng camera. Hãy cho phép camera hoặc chọn ảnh mã QR.": "The browser denied camera access. Allow the camera, or choose an image of the QR code.",
  "Không tìm thấy camera trên thiết bị này. Hãy chọn ảnh mã QR hoặc dán liên kết.": "No camera was found on this device. Choose an image of the QR code, or paste the link.",
  "Không mở được camera. Hãy chọn ảnh mã QR hoặc dán liên kết.": "The camera could not be opened. Choose an image of the QR code, or paste the link.",
  "Cần HTTPS (hoặc localhost) để dùng camera. Hãy chọn ảnh mã QR hoặc dán liên kết.": "The camera needs HTTPS (or localhost). Choose an image of the QR code, or paste the link.",
  "Trình duyệt này không hỗ trợ camera. Hãy chọn ảnh mã QR hoặc dán liên kết.": "This browser does not support the camera. Choose an image of the QR code, or paste the link.",
  "Không thấy mã QR trong ảnh. Hãy chọn ảnh rõ nét, đủ cả khung mã.": "No QR code was found in the image. Choose a sharp image that shows the whole code.",
  "Không đọc được ảnh này. Hãy chọn tệp ảnh PNG hoặc JPEG chứa mã QR.": "This image could not be read. Choose a PNG or JPEG image that contains a QR code.",
};

export default function QrScanner({ onResult, onClose, parse = shareValue, hint }: {
  onResult: (value: string) => void;
  onClose: () => void;
  parse?: (text: string) => string;
  hint?: string;
}) {
  const { t } = useT();
  const say = (m: string) => t(m, SCAN_EN[m] ?? "This is not a VNU-Trust share link.");
  const videoRef = useRef<HTMLVideoElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const decoderRef = useRef<Decoder | null>(null);
  const doneRef = useRef(false);
  const cbRef = useRef({ onResult, onClose });
  cbRef.current = { onResult, onClose };
  const [camErr, setCamErr] = useState("");
  const [msg, setMsg] = useState("");

  /** Trả true nếu nội dung hợp lệ và đã báo kết quả. */
  const accept = (text: string): boolean => {
    if (doneRef.current) return true;
    try {
      const value = parse(text);
      doneRef.current = true;
      cbRef.current.onResult(value);
      return true;
    } catch (e) {
      setMsg((e as Error).message);
      return false;
    }
  };

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let stream: MediaStream | null = null;
    const stopStream = () => { stream?.getTracks().forEach((t) => t.stop()); stream = null; };

    const tick = async () => {
      if (cancelled || doneRef.current) return;
      const video = videoRef.current;
      try {
        if (video && decoderRef.current && video.readyState >= 2) {
          const text = await decoderRef.current(video);
          if (cancelled) return;
          if (text && accept(text)) { stopStream(); return; }
        }
      } catch { /* khung hình lỗi: thử khung sau */ }
      if (!cancelled) timer = setTimeout(() => { void tick(); }, SCAN_EVERY_MS);
    };

    const start = async () => {
      if (!window.isSecureContext) {
        setCamErr("Cần HTTPS (hoặc localhost) để dùng camera. Hãy chọn ảnh mã QR hoặc dán liên kết.");
        return;
      }
      if (!navigator.mediaDevices?.getUserMedia) {
        setCamErr("Trình duyệt này không hỗ trợ camera. Hãy chọn ảnh mã QR hoặc dán liên kết.");
        return;
      }
      try {
        const s = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: "environment" } }, audio: false,
        });
        if (cancelled) { s.getTracks().forEach((t) => t.stop()); return; }
        stream = s;
        decoderRef.current = await makeDecoder();
        if (cancelled) { stopStream(); return; }
        const video = videoRef.current;
        if (video) {
          video.srcObject = s;
          try { await video.play(); } catch { /* autoplay bị chặn: người dùng vẫn thấy khung */ }
        }
        void tick();
      } catch (e) {
        if (!cancelled) setCamErr(cameraError(e));
        stopStream();
      }
    };

    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") cbRef.current.onClose(); };
    document.addEventListener("keydown", onKey);
    void start();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      document.removeEventListener("keydown", onKey);
      stopStream();
      if (videoRef.current) videoRef.current.srcObject = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const onFile = async (file: File | undefined) => {
    if (!file) return;
    setMsg("");
    let bmp: ImageBitmap | null = null;
    try {
      decoderRef.current ??= await makeDecoder();
      bmp = await createImageBitmap(file);
      const text = await decoderRef.current(bmp);
      if (!text) { setMsg("Không thấy mã QR trong ảnh. Hãy chọn ảnh rõ nét, đủ cả khung mã."); return; }
      accept(text);
    } catch {
      setMsg("Không đọc được ảnh này. Hãy chọn tệp ảnh PNG hoặc JPEG chứa mã QR.");
    } finally {
      bmp?.close();
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/50 p-4">
      <div role="dialog" aria-modal="true" aria-labelledby="qr-scan-h" className="sheet shadow-raised p-5 w-full max-w-md space-y-4">
        <div className="flex items-center justify-between gap-3">
          <h2 id="qr-scan-h" className="text-lg font-semibold">{t("Quét mã QR", "Scan QR code")}</h2>
          <button type="button" className="btn-secondary" autoFocus onClick={() => cbRef.current.onClose()}>{t("Đóng", "Close")}</button>
        </div>
        {camErr ? (
          <p role="alert" className="rounded-sheet bg-son-tint text-son p-3 text-sm">{say(camErr)}</p>
        ) : (
          <video ref={videoRef} playsInline muted className="w-full rounded-sheet border border-rule bg-black aspect-square object-cover" />
        )}
        <p className="text-sm text-muted">{hint ?? t("Đưa mã QR người học gửi vào khung hình.", "Point the camera at the QR code the holder sent you.")} {t("Mọi bước giải mã diễn ra trên máy bạn.", "All decryption happens on your device.")}</p>
        {msg && <p role="alert" className="rounded-sheet bg-son-tint text-son p-3 text-sm">{say(msg)}</p>}
        <div>
          <input ref={fileRef} type="file" accept="image/*" className="sr-only" id="qr-scan-file"
            onChange={(e) => { void onFile(e.target.files?.[0]); }} />
          <label htmlFor="qr-scan-file" className="btn-secondary cursor-pointer inline-flex">{t("Chọn ảnh mã QR", "Choose a QR code image")}</label>
        </div>
      </div>
    </div>
  );
}
