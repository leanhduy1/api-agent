# `docs/` có hai loại file, và chỉ một loại đọc được

## Tài liệu dùng tool, đọc được

| file | đọc khi |
|---|---|
| `DOC_KET_QUA.md` | bạn có `findings.json` và cần biết tin finding nào |
| `XU_LY_SU_CO.md` | một thứ hỏng, và triệu chứng đang dẫn bạn đi sai đường |
| `KIEN_TRUC.md` | bạn sắp **sửa** tool |
| `THEM_MUC_TIEU.md` | bạn muốn chạy trên một app khác |
| `MO_RONG_SKILL.md` | bạn muốn agent tìm được thêm lớp lỗ hổng khác |

## Tài liệu từng khối kiến trúc, trong `khoi/`

Dành cho người **nhận một khối để cải thiện**. Mỗi file nói khối đó hiện triển khai thế nào, bất
biến nào không được làm vỡ, **chỗ đã sập thật** kèm hậu quả đo được, chỗ còn hở, và cách kiểm.

| file | khối | quy mô |
|---|---|---|
| `khoi/TOOLS.md` | `tools/` | 15 file, 6.386 dòng |
| `khoi/PROXY_SANDBOX.md` | `proxy/`, `sandbox/` | 8 file, 2.127 dòng |
| `khoi/AGENT_BACKENDS.md` | `agent/`, `backends/` | 15 file, 6.135 dòng |
| `khoi/EVAL.md` | `eval/` | 32 file, 7.181 dòng *(số của cây nguồn, bản phát hành ít hơn 2 file đo đạc)* |
| `khoi/PROMPT_SKILL.md` | `prompts/`, `skills/` | 67 file dữ liệu |

Đọc `KIEN_TRUC.md` trước để biết khối nào làm gì, rồi đọc file của khối bạn nhận.

Cộng `chung_nhan_docker.json`, file **duy nhất** của thư mục này mà máy đọc:
`scripts/chay_va_ghi.py` mở nó, và ba phép kiểm cần Docker chết nếu nó thiếu. Đừng gõ tay vào đó,
nó chỉ sinh ra khi một lượt chạy có mã thoát 0.

## Chỗ giữ tên, KHÔNG có nội dung

`CHAN_DOAN_E0.md`, `CLAIM_KHOI.md`, `CONFORMANCE.md`, `DIVERGENCE.md`, `PLAN.md`,
`PLAN_CAI_THIEN.md`, `SOAT_DAP_AN.md`, `SOAT_STRIX.md`.

Tám file này mỗi cái chỉ vài trăm byte. Chúng tồn tại vì **chú thích trong mã nguồn dẫn tới
chúng**, và một đường dẫn chết trong chú thích thì khó chẩn hơn một file nói rõ mình trống.

Nội dung thật của chúng là tài liệu nội bộ của đồ án: kế hoạch, bảng ánh xạ sang phép kiểm, nhật ký
chỗ làm khác Strix, và các lượt soát đáp án. **Bản giao không kèm chúng có chủ đích**, vì chúng là
đồ nghiên cứu chứ không phải phần của tool.

Lời dẫn trong chú thích được giữ nguyên, cũng có chủ đích: nó cho biết một quyết định thiết kế có
lý do ghi lại được, và lý do đó truy được nếu bạn hỏi nhóm làm đồ án.
