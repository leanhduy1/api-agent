"""Bộ thu SSRF, mục 420 `DECISIONS.md`. Chạy TRONG mạng docker của lab, không trên host.

Ghi mọi request tới nó vào `/nhat_ky/bo_thu.jsonl`: mốc, IP nguồn, method, đường dẫn, header, thân
(tối đa 4 KB). Trả về một thân chứa đúng token ở đoạn đầu đường dẫn, để agent thấy được "kênh phản
hồi" khi máy mục tiêu trả lại nội dung đó.

`GET /__nhat_ky?token=<t>` trả các lần gọi mang token đó, `?tat_ca=1` trả hết, cho harness đọc qua
cổng chỉ mở trên 127.0.0.1 của host. Không dùng thư viện ngoài, chỉ thư viện chuẩn.

Tra Strix: `vendor/strix/strix/skills/vulnerabilities/ssrf.md:126-128` dặn dùng một máy chủ ngoài
như
interactsh hay Burp Collaborator để xác nhận SSRF mù. Không chép công cụ, vì lab không có đường ra
ngoài và bộ thu phải nằm trong mạng lab. Lấy đúng ý: xác nhận bằng một lần gọi tới, không bằng
lời kể.
"""

import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

NHAT_KY = os.environ.get("BO_THU_NHAT_KY", "/nhat_ky/bo_thu.jsonl")


class XuLy(BaseHTTPRequestHandler):
    def _ghi_va_tra(self) -> None:
        sp = urlsplit(self.path)
        if sp.path == "/__nhat_ky":
            q = parse_qs(sp.query)
            token = (q.get("token") or [""])[0]
            tat_ca = (q.get("tat_ca") or [""])[0] == "1"
            out = []
            if os.path.exists(NHAT_KY):
                with open(NHAT_KY, encoding="utf-8") as f:
                    for dong in f:
                        o = json.loads(dong)
                        if tat_ca or (token and token in o["path"]):
                            out.append(o)
            body = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        n = int(self.headers.get("Content-Length") or 0)
        than = self.rfile.read(min(n, 4096)) if n else b""
        o = {
            "ts": time.time(),
            "src_ip": self.client_address[0],
            "method": self.command,
            "path": self.path,
            "headers": list(self.headers.items()),
            "body": than.decode("utf-8", "replace"),
        }
        with open(NHAT_KY, "a", encoding="utf-8") as f:
            f.write(json.dumps(o) + "\n")
        token = sp.path.strip("/").split("/")[0]
        body = json.dumps({"bo_thu": "da_nhan", "token": token}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _ghi_va_tra

    def log_message(self, *a: object) -> None:
        pass


if __name__ == "__main__":
    os.makedirs(os.path.dirname(NHAT_KY), exist_ok=True)
    ThreadingHTTPServer(("0.0.0.0", 8080), XuLy).serve_forever()
