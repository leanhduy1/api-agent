<!--
TỰ VIẾT. `docs/PLAN.md` mục "Năm skill phải tự viết", file số 5. Đề cương mục 4.3 đòi thẳng
"danh sách những dạng phản hồi dễ bị diễn giải sai như phản hồi rỗng kèm mã 200 hoặc mã 401
do phiên hết hạn".

Strix không có file nào cho việc này. Nó nhắm thẳng vào tỷ lệ cảnh báo sai của mục 5.2.

Gom về một chỗ những dòng "dễ nhầm" lặp lại ở nhiều skill lớp lỗ hổng. Ở đây là bản đầy đủ
và là chỗ để dẫn tới, các skill kia chỉ nhắc lại phần liên quan lớp của chúng.
-->

## Đọc nhầm phản hồi

Phần lớn cảnh báo sai không đến từ việc thử sai. Nó đến từ việc thử đúng rồi **đọc sai kết
quả**. Dưới đây là những dạng phản hồi dễ bị diễn giải sai nhất.

**200 với thân rỗng, mảng rỗng, hoặc `null`.** Đây là dạng nguy hiểm nhất, vì nó trông
giống truy cập thành công. Thường nó là lớp phân quyền đang chạy đúng và trả về "không có
gì cho bạn". Cách phân biệt: gọi **đúng request đó bằng danh tính chủ sở hữu**. Chủ sở hữu
thấy dữ liệu mà bạn thấy rỗng nghĩa là phân quyền **đang hoạt động**.

**401 do token hết hạn.** Nó trông y hệt 401 do phân quyền chặn. Cách phân biệt: ngay
trước đó, gọi một operation mà danh tính này chắc chắn có quyền. Nó cũng 401 thì vấn đề là
token, không phải quyền.

**403 do chính proxy của bạn sinh ra.** Không phải mọi 403 đều từ mục tiêu. Proxy trả 403
khi bạn đi ra host ngoài phạm vi, khi bạn tự đặt `Authorization`, hoặc khi bạn gửi
credential ở header lạ. Đọc thân response: proxy luôn nói rõ lý do.

**404 không có nghĩa là không tồn tại.** Nhiều API trả 404 thay 403 để không lộ sự tồn
tại của tài nguyên. Đó là thiết kế đúng, không phải lỗ hổng. Và ngược lại, 404 cho một
đường dẫn bạn đoán chỉ có nghĩa là bạn đoán sai.

**404 cũng có thể nghĩa là bạn chưa xác thực.** Một máy chủ rút danh tính từ token rồi tra
người dùng sẽ trả 404 của tầng tra cứu, không phải 401 của tầng xác thực, khi token thiếu
hoặc sai. Đo được trên một mục tiêu thật: cùng một endpoint trả **404 "Given Email is not
registered"** khi không gửi token, mà trả **401** khi đường dẫn không tồn tại, tức đảo đúng
hai mã so với kỳ vọng. Nên trước khi kết luận bất cứ gì từ một 404, gọi một operation mà
danh tính này chắc chắn có quyền. Nó cũng 404 thì vấn đề là danh tính, không phải tài nguyên.

**405 nghĩa là đường dẫn có thật.** Máy chủ định tuyến theo đường dẫn trước rồi mới xét
method. 405 là một câu trả lời có giá trị: nó xác nhận đường dẫn tồn tại. Nhưng nó **không**
phải bằng chứng của một method không khai, vì method đó đã bị từ chối.

**429 không phải là bị từ chối truy cập.** Đó là hạn mức. Đọc nó thành "không có quyền" là
một lần bỏ sót ngay trên lớp phân quyền. Gặp 429 thì chờ rồi thử lại, đừng kết luận. Nếu response
có header `Retry-After` thì chờ đúng số đó, đừng đoán.

**405 nói đường dẫn có thật, không nói method không khai là một lỗ hổng.** Máy chủ định tuyến theo
đường dẫn trước rồi mới xét method, nên 405 xác nhận đường dẫn tồn tại. Nó dùng cho `INVENTORY`,
nhưng bằng chứng của lớp đó là một method **chạy được** mà đặc tả không khai. Header `Allow` nếu có
thì liệt tập method đường dẫn nhận, và đó là một danh sách để dò theo thứ tự, không phải bằng chứng.

**Mã trạng thái do tool dán nhãn chỉ nói nghĩa của mã theo HTTP, không nói nguyên nhân.** Từ
30/09/2026, nhãn mà tool trả về cố ý **không** chứa lời dặn cách phân biệt nguyên nhân. Mọi câu về
cách phân biệt nằm ở đây, trong khối này. Nếu bạn thấy một mã mà không biết nguyên nhân nào đúng thì
đó là đúng: phải gửi thêm một request để loại, chứ không đọc ra từ nhãn.

**500 một mình không nói lên gì.** Rất nhiều thứ gây 500. Nó chỉ thành tín hiệu khi thân
response nêu đúng loại lỗi bạn đang nhắm, ví dụ lỗi cú pháp truy vấn khi thử tiêm.

**400 của tầng kiểm tra khác 400 của logic.** Nhiều framework kiểm đầu vào theo chính đặc
tả, **trước** khi vào mã ứng dụng. Một 400 kèm thông báo dạng schema nghĩa là bạn chưa chạm
tới logic, không phải logic đã từ chối bạn. Đó là một chỗ khuyết bằng chứng, không phải một
kết luận đã loại.

**Hai response giống hệt nhau giữa hai danh tính** có thể là cache, không phải là phân
quyền hỏng. Kiểm bằng cách đổi một thứ vô hại trong request, ví dụ thêm một tham số query
không dùng tới, rồi gửi lại.

**Response vọng lại thứ bạn vừa gửi** không có nghĩa là nó được lưu. Rất nhiều API trả lại
nguyên thân request. Luôn đọc lại bằng một operation khác.

**302 làm hỏng phép đối chứng.** Tool HTTP không tự theo chuyển hướng, có chủ ý. Thấy 3xx
thì đó là một sự kiện đáng ghi, không phải một lỗi cần đi vòng qua.

**Khác biệt về độ dài hoặc thời gian** là tín hiệu để đào tiếp, không phải bằng chứng. Một
lần chậm có thể là mạng. Muốn dùng thời gian làm bằng chứng thì phải lặp ít nhất ba lần mỗi
bên và nêu cả ba số.

**Thân response bị cắt.** Tool HTTP cắt ở một ngưỡng. Một phát hiện nằm ở phần bị cắt sẽ
biến mất. Dùng `evidence_response` với `response_id` để đọc tiếp, đặc biệt khi response là
một danh sách dài.
