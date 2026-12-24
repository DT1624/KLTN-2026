import { Routes, Route, Navigate } from "react-router-dom";
import Layout from "./components/Layout";
import Protected from "./components/Protected";
import Home from "./pages/Home";
import WalletPage from "./pages/Wallet";
import Holder from "./pages/Holder";
import PrintCredential from "./pages/PrintCredential";
import Issuer from "./pages/Issuer";
import Verifier from "./pages/Verifier";
import Verify from "./pages/Verify";
import AnswerRequest from "./pages/AnswerRequest";
import PairWallet from "./pages/PairWallet";
import Admin from "./pages/Admin";
import Account from "./pages/Account";
import Council from "./pages/Council";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Home />} />
        <Route path="wallet" element={<WalletPage />} />
        <Route path="account" element={<Protected><Account /></Protected>} />
        <Route path="verify" element={<Verify />} />
        <Route path="verify/:token" element={<Verify />} />
        <Route path="request" element={<AnswerRequest />} />
        <Route path="pair" element={<PairWallet />} />
        <Route path="holder" element={<Protected><Holder /></Protected>} />
        <Route path="holder/print" element={<Protected><PrintCredential /></Protected>} />
        <Route path="issuer" element={<Protected roles={["issuer"]}><Issuer /></Protected>} />
        <Route path="verifier" element={<Protected><Verifier /></Protected>} />
        <Route path="admin" element={<Protected roles={["admin", "root"]}><Admin /></Protected>} />
        {/* Không chặn theo vai trò khai trong ví: quyền root thuộc hội đồng (multisig) do hợp đồng quyết định,
            trang tự kiểm `isOwner`/`callerIsRoot` rồi báo rõ nếu không đủ quyền. */}
        <Route path="council" element={<Protected><Council /></Protected>} />
        {/* Đường cũ của trang Quản trị gốc. */}
        <Route path="root" element={<Navigate to="/council" replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
