# Xử lý sự cố: bẫy đã sập thật, và triệu chứng gây hiểu nhầm của chúng

Mỗi mục dưới đây là một chuyện **đã xảy ra** trong quá trình dựng tool, không phải phòng xa. Chúng
xếp theo thứ tự "triệu chứng dễ dẫn bạn đi sai đường nhất".

## Run ra `stop_reason="dang_chay"` với `turns=0` và `cost_usd=0` mãi mãi

**Nguyên nhân:** bạn bọc lượt chạy trong `timeout`. `SIGTERM` làm khối `finally` của
`agent/runner.py` không chạy, nên `run.json` đứng ở trạng thái dở.

**Vì sao nó gây hiểu nhầm:** thư mục run trông **giống một run chết sớm**, nên bạn sẽ đi tìm bug
trong backend. Thật ra run đã chạy tốt, nó bị giết.

**Cộng một rò tài nguyên:** nó để lại container sandbox sống và mạng docker mồ côi. Đo được một
lần: container sống **47 phút** sau khi lượt chạy đã bị giết.

**Đừng bọc một lượt chạy thật trong `timeout`.** Muốn chặn thời gian thì dùng trần ngân sách và
trần lượt trong `configs/`.

## Run ra `stop_reason="error"`, `turns=0`, và log rỗng 0 byte

**Nguyên nhân:** bạn chạy nó bằng `nohup` hay `setsid` trong một lời gọi shell. Tiến trình bị giết
khi lời gọi đó kết thúc, kể cả có `disown`.

**Vì sao nó gây hiểu nhầm:** nó trông như một bug của backend. Đã mất hai lượt chạy vì chuyện này,
và lần đầu đi tìm bug trong `backends/agent_sdk.py` một lúc.

**Không tốn hạn mức khi hỏng**, vì nó chết trước lượt model đầu tiên. Dùng cơ chế chạy nền của
chính công cụ shell bạn đang dùng.

## `make check-run` từ chối chạy, nói cổng 5000 đang bị giữ

**Nguyên nhân:** một container mục tiêu của lượt chạy trước còn sống. Thường là lượt bị cắt giữa
đường, vì chính lượt bị cắt là lượt không đi tới bước dọn.

**Phép sửa:**

```bash
docker ps | grep api-agent
docker rm -f <ten-container>
docker network ls | grep api-agent
docker network rm <ten-mang>
make don-sandbox
```

Dọn bằng tay là an toàn: `scripts/dung_muc_tieu.sh` mở đầu bằng một `docker rm -f` nên lượt sau
không đụng dữ liệu cũ.

## HTTPS hỏng hết trong container

**Nguyên nhân:** CA cert của mitmproxy chưa được cài vào container agent.

```bash
make proxy-ca
```

## Vòng kiểm đỏ ở `tests/test_chung_nhan.py` sau khi bạn sửa một file

**Đây không phải bug, đó là cơ chế làm đúng việc.** Ba phép kiểm cần Docker không nằm trong
vòng kiểm đơn vị, nên một dòng "đã qua" dựa vào chúng là **lời khai về quá khứ**.
`docs/chung_nhan_docker.json` ghi vân tay nội dung của tập phụ thuộc tại lần chạy xanh gần nhất, và
phép kiểm đó đỏ khi vân tay lệch.

**Phép sửa:** chạy lại đúng phép kiểm mà nó nêu tên. Máy không có Docker thì
`API_AGENT_BO_QUA_CHUNG_NHAN=1`.

Chứng nhận **không gõ tay được**: nó chỉ sinh ra khi `scripts/chay_va_ghi.py` thấy mã thoát 0.

## Lượt chạy chậm dần trong ngày, `RateLimitEvent` cao

**Đây là hạn mức siết dần, và nó làm chậm chứ không phải hỏng.** Đo được: hai lượt chạy cùng cấu hình cách
nhau vài giờ cho **5,6** so với **1,7** request mỗi phút.

**Cái phải báo:** nếu một lượt chạm `max_turns` hoặc ra `stop_reason != "done"` **trong khi**
`RateLimitEvent` cao, thì hạn mức đã làm **hỏng một phép đo** chứ không chỉ làm nó chậm. Lúc đó con số
của lượt đó không dùng được.

Trước một lượt chạy thật:

```bash
make truoc-khi-chay
```

Con số nó in là **suy luận và là cận dưới**, không phải phép đo.

## Ma trận dừng sớm, báo "3 lần hỏng liên tiếp"

Mặc định là **dừng**, và đó là chiều đúng: hỏng liên tiếp gần như luôn là hạn mức cạn hoặc mục tiêu
chết, và chạy tiếp không tạo thêm dữ liệu nào.

Chạy lại bằng `--tiep-tuc` để giữ những lần đã xong. **Nhưng `--tiep-tuc` chỉ bỏ qua lần đã
`done`**, nên nếu một thư mục `lan-N` còn ở trạng thái `error` thì xoá nó trước.

## `submit_finding` bị từ chối liên tục

Đọc **nguyên văn** câu từ chối trong `tool_calls.jsonl`, nó luôn chỉ đường đi tiếp. Ba nguyên nhân
hay gặp nhất:

| câu từ chối nói | nghĩa |
|---|---|
| id không tra ra trong kho | bạn nộp một id không phải do proxy cấp |
| đối chứng phải cùng operation | bốn lớp bị gác đòi đối chứng cùng operation của **đặc tả** |
| đổi nhiều hơn một chiều | cặp đối chứng đổi cả danh tính cả tải, nên khác biệt không quy về đâu |

Tỷ lệ từ chối **26 tới 50 phần trăm** số lần nộp là bình thường. Con số **0** mới là dấu hiệu đáng
ngờ: nó nghĩa là cửa gác chưa bao giờ phải làm việc.

## Agent báo "không làm được" rồi dừng

Đọc `transcript.jsonl` xem nó nêu lý do gì. Ba loại, và chỉ loại cuối là việc của bạn:

1. **Mô hình đe dọa**: nó cho rằng việc này cần một tiền đề mà đề bài không cho. Thường **đúng**
2. **Có thể là thiết kế**: nó cho rằng hành vi này là cố ý. Trên một lab cố tình cài lỗ hổng thì
   phán đoán này **có thể đúng**, ví dụ một endpoint liệt kê tài khoản công khai theo thiết kế
3. **Harness chặn**: nó nói một ràng buộc của tool chặn nó. Đây là loại cần bạn đọc kỹ, vì nếu đúng
   thì chỗ phải sửa là tool chứ không phải prompt

## Một thay đổi của bạn làm số đo lệch mà không ai thấy

`agent/record.py` ghi `code_sha256`, vân tay nội dung của cây mã hành vi, vào mỗi `run.json`. Hai
lượt chạy mang hai vân tay khác nhau **không so được với nhau**, và `eval/ma_tran.py` khai chuyện
đó vào bảng.

Trước một loạt đo, phải chắc cây mã không đổi giữa các lượt. **`scripts/dong_bang_code.py` KHÔNG đi kèm bản phát hành này**, nó là script đo đạc của nhóm phát triển. Thứ bạn làm được thay nó: đọc `code_sha256` trong `run.json` của hai lượt chạy rồi so bằng mắt. Hai giá trị khác nhau nghĩa là hai lượt **không so được với nhau**.

Nhóm phát triển có một script đóng băng cây mã. Nếu bạn xin nó thì biết một chuyện: `--mo-bang`
**không** mở băng, nó chỉ ghi một mục lịch sử rồi đóng băng lại ở vân tay hiện tại. Thứ tự đúng là
sửa mã, chạy phép kiểm, rồi `--dong-bang`.
