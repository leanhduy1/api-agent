VENV := .venv
PY := $(VENV)/bin/python
UV := uv
CA := $(HOME)/.mitmproxy/mitmproxy-ca-cert.pem

.PHONY: setup sandbox proxy-ca check-proxy check-sandbox check-run check-cong-cu check-bo-thu don-sandbox truoc-khi-chay thuoc-dong dung-cho bo-do bo-do-liet-ke

# `uv sync` đọc `uv.lock`, nên hai máy cài ra ĐÚNG cùng bộ version. Bản trước dùng
# `uv pip install -e ".[dev]"`, tức chỉ có cận dưới `mypy>=1.11` và không khoá gì, và nó hỏng
# thật: 07/10/2026 một bản clone sạch kéo về mypy 2.4.0 trong khi máy build có 2.3.1, và 2.4.0
# bắt một chỗ mà 2.3.1 cho qua, nên `make check` ĐỎ ngay sau khi clone.
#
# Và `--extra sdk` ở đây chứ không phải tuỳ chọn: `agent_sdk` là backend MẶC ĐỊNH, nên một venv
# thiếu nó thì `python -m agent run` không chạy được, mà không file nào từng bảo người clone cài
# nó. mitmproxy thì vẫn tách ra, xem `setup-docker`, vì nó nặng và chỉ ba phép kiểm cần.
## Tao .venv theo uv.lock, nen moi may cai ra DUNG cung mot bo version.
## Gom ca extra `sdk` (backend mac dinh) va `proxy` (mitmdump). Ca hai deu BAT BUOC:
## `agent/runner.py` dung mitmdump cho moi lan `python -m agent run`, khong co co nao tat.
setup:
	$(UV) sync --python 3.12 --extra dev --extra sdk --extra proxy

## Sinh CA cert của mitmproxy nếu chưa có, rồi chép vào build context của sandbox.
proxy-ca:
	@if [ ! -f "$(CA)" ]; then \
		echo "chua co CA, chay mitmdump vai giay de sinh..."; \
		$(VENV)/bin/mitmdump -q --listen-port 18080 >/dev/null 2>&1 & \
		sleep 6; kill %1 2>/dev/null || true; \
	fi
	@test -f "$(CA)" || (echo "sinh CA that bai, kiem tra: $(VENV)/bin/mitmdump --version"; exit 1)
	@mkdir -p sandbox/certs
	@cp "$(CA)" sandbox/certs/
	@echo "CA cert san sang o sandbox/certs/"

## Mục kiểm chứng 9 và 10. Cần docker và ảnh sandbox, nên không nằm trong `make check`.
## Đi qua `chay_va_ghi.py` để lần chạy xanh được ghi vào `docs/chung_nhan_docker.json`.
## Rà container sandbox và mạng docker mồ côi. `make don-sandbox XOA=1` để dọn thật.
## Bẫy `S-38`: một run bị `timeout` giết để lại 1 container sống 47 phút và 2 mạng mồ côi.
don-sandbox:
	./scripts/don_sandbox.sh $(if $(XOA),--xoa,)

check-proxy: sandbox
	$(PY) scripts/chay_va_ghi.py check-proxy

## Mục kiểm chứng 9 phần cách ly, và mục kiểm chứng 12 phần mạng. Dùng **chính** ba lớp mà
## `agent/runner.py` dùng, theo đúng thứ tự đó, nên nó không trôi khỏi đường sản phẩm như một kịch
## bản tự dựng lấy môi trường. 15 phép đo, khoảng 15 giây, cần docker và ảnh sandbox.
check-sandbox: sandbox
	$(PY) scripts/chay_va_ghi.py check-sandbox

## Mục kiểm chứng 1 và nửa mục 11, trên VAmPI thật qua mitmdump thật. Không tốn hạn mức:
## backend `scripted` thay cho model. Cần ảnh VAmPI, xem targets/vampi/README.md.
check-run:
	$(PY) scripts/chay_va_ghi.py check-run

## Công cụ quét của sandbox Kali chạy thật qua proxy. Cần Docker và VAmPI ở cổng 5000.
check-cong-cu:
	$(PY) scripts/chay_va_ghi.py check-cong-cu

## Bộ thu SSRF trong mạng lab, 5 phép trên mạng tạm. Cần Docker và ảnh api-agent-sandbox:dev.
check-bo-thu:
	$(PY) scripts/chay_va_ghi.py check-bo-thu

## Tiền kiểm hạn mức TRƯỚC khi chạy một run thật. Không cần Docker, không tốn hạn mức.
## Mã thoát 0 an toàn, 1 nên chờ, 2 gần chắc bị cắt. Nó là một CỐ VẤN chứ không phải cửa gác,
## và con số nó in là SUY RA từ run gần nhất, không phải một phép đo mức hiện tại.
## `make` sẽ in `Error 1` hoặc `Error 2` khi nó khuyên chờ. Đó là TÍN HIỆU, không phải một lỗi:
## mã thoát chính là đầu ra của lệnh này.
truoc-khi-chay:
	$(PY) scripts/truoc_khi_chay.py

## Bộ dò năng lực, giai đoạn E1 của làn E. Micro-task KHÔNG gửi HTTP, kích thích là bản ghi sẵn
## ở eval/micro/. `make bo-do-liet-ke` không gọi model, KHÔNG tốn hạn mức.
## `make bo-do CAU_HINH=full RA=runs/bo-do/v1.json` thì CÓ gọi model thật, tốn hạn mức.
bo-do-liet-ke:
	$(PY) -m eval.bo_do --liet-ke

bo-do:
	@test -n "$(CAU_HINH)" || (echo "can CAU_HINH=full|full_v2|..."; exit 2)
	$(PY) -m eval.bo_do --cau-hinh $(CAU_HINH) $(if $(RA),--ra $(RA),)

## Thước đo theo TỪNG DÒNG đáp án, giai đoạn E1 của làn E. Không cần Docker, không tốn hạn mức.
## Gộp nhiều lần lặp của MỘT cấu hình thành một tỷ lệ cho từng dòng, thay cho một điểm tổng.
##   make thuoc-dong APP=vampi BAN=co_lo_hong RUNS="runs/a runs/b runs/c"
##   make thuoc-dong APP=vampi BAN=co_lo_hong RUNS="..." SO_VOI="..."
## `SO_VOI` là phép so v1 với v2 mà cổng E3 đọc. Nó bắt cả chiều TỤT, thứ điểm tổng không bắt
## được khi hai dòng đổi ngược chiều nhau. Mã thoát 2 nghĩa là một cửa chặn trộn lẫn đã bắn.
thuoc-dong:
	@test -n "$(RUNS)" || (echo "can RUNS=\"runs/a runs/b\""; exit 2)
	@test -n "$(APP)" || (echo "can APP=vampi|crapi|expensr"; exit 2)
	@test -n "$(BAN)" || (echo "can BAN=co_lo_hong|da_va, bo cham khong doan ban muc tieu"; exit 2)
	$(PY) -m eval.thuoc_dong --app $(APP) --ban $(BAN) $(RUNS) \
		$(if $(SO_VOI),--so-voi $(SO_VOI),)

## Thước ĐÚNG CHỖ, bất kể nhãn: dòng đáp án nào bị chạm ở đúng operation và tham số nhưng finding
## khai một `vuln_class` khác. Đây là thiết bị CHẨN ĐOÁN, không phải một mức chấm, và con số vào
## luận văn vẫn là mức chặt. Nó ném mã thoát 2 với `expensr`, vì đáp án app đó trùng khoá
## `(operation, parameter)` ở 2 chỗ nên thước này không dùng được ở đó.
## `make dung-cho APP=vampi RUNS="runs/a runs/b"`.
dung-cho:
	@test -n "$(RUNS)" || (echo "can RUNS=\"runs/a runs/b\""; exit 2)
	@test -n "$(APP)" || (echo "can APP=vampi|crapi|expensr"; exit 2)
	$(PY) -m eval.dung_cho --app $(APP) $(RUNS) $(if $(CHI_TIET),--chi-tiet,)

## Dựng ảnh sandbox. Cần CA cert nên chạy proxy-ca trước.
sandbox: proxy-ca
	docker build -t api-agent-sandbox:dev sandbox/

