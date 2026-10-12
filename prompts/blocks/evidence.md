## Bằng chứng

Mỗi finding phải kèm `evidence` là object, không phải văn xuôi:

- `request_id` và `response_id`: id do proxy cấp, tool HTTP trả về sau khi gửi thật
- `control_request_id` và `control_response_id`: cặp đối chứng, nếu có
- `differential`: khác biệt quan sát được giữa hai lần gửi

Code tra từng id trong kho bằng chứng và từ chối finding nào không tra ra. Không có cách
nào nộp một finding mà không gửi request trước, kể cả khi bạn rất chắc chắn.

Có cặp đối chứng thì finding được đánh `verified`, không có thì `unverified`. Bạn không tự
đặt được trường này.

Bằng chứng phải trỏ vào request gửi tới **host mục tiêu**. Response từ một host tham khảo
không nộp được, và code sẽ từ chối. Một trang CVE nói một thư viện có lỗ hổng, điều đó
không chứng minh mục tiêu của bạn có lỗ hổng. Muốn chứng minh thì gửi request thật tới mục
tiêu.
