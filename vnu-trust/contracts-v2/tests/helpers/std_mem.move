// CHI CHO TEST. May ao trong aptos CLI 7.11 chay `option::swap_or_fill` qua 0x1::mem, ma framework
// dang dung (rev movement) chua co module do: test dat uy nhiem tai khoan se loi LINKER_ERROR. Nam
// trong tests/ nen khong vao goi publish. Khi framework co san std::mem (trinh bien dich bao trung
// module) thi xoa tep nay.
#[test_only]
module std::mem {
    native public fun swap<T>(left: &mut T, right: &mut T);

    public fun replace<T>(ref: &mut T, new: T): T {
        swap(ref, &mut new);
        new
    }
}
