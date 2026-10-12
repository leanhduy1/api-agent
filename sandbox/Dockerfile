# Sandbox cho agent ở chặng 1.
#
# Nhỏ có chủ ý. Không dùng ảnh 5.9GB của Strix vì ổ đĩa của máy này đã từng chật, xem
# PROGRESS.md. Ảnh này khoảng 200-300MB.
#
# CA cert của mitmproxy phải nằm sẵn ở sandbox/certs/ trước khi build. `make sandbox` lo
# việc chép. Không có nó thì mọi request HTTPS trong container hỏng, và theo docs/PLAN.md
# thì đó là cái bẫy làm mất nửa ngày.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        jq \
        iproute2 \
        iptables \
    && rm -rf /var/lib/apt/lists/*

COPY certs/mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy.crt
RUN update-ca-certificates

# Kho tin cậy của hệ thống không đủ: Python và một số công cụ đọc kho riêng.
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /work
CMD ["sleep", "infinity"]
