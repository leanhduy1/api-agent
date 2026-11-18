# Sandbox cho agent. Nền Kali, theo mẫu của Strix, chốt 18/10/2026.
#
# **Vì sao đổi khỏi `python:3.12-slim`, và vì sao chỉ đổi được bây giờ.** `docs/PLAN.md:250` chọn
# slim với đúng một lý do: *"không dùng ảnh 5.9GB của Strix vì ổ đĩa đang 95%"*. Lý do đó hết hiệu
# lực từ 29/09/2026, `docs/PLAN.md:530` ghi `/` đi từ 15G lên 163G trống. Và `docs/PLAN.md:288` của
# chặng 2 đã ghim sẵn điều kiện mở: *"Cài thêm công cụ vào sandbox nếu tuần 3 cho thấy agent thật sự
# cần"*.
#
# Căn cứ "thật sự cần" đã đo được ngày 18/10/2026: khoá ký của `vampi-09` là một chuỗi 6 chữ thường,
# nằm **ngoài** tầm quét cạn bằng Python thuần trong trần 2 CPU, mà **trong** tầm một danh sách từ
# cộng `john`. Người học chốt lấy trọn bộ công cụ như Strix, nguyên văn *"việc bên nào tìm ra éo
# quan trọng"*. Hệ quả cho luận văn: từ đây phép đo là **agent cộng bộ quét**, không phải agent một
# mình, và chương 5 phải nói đúng chữ đó. Xem mục ngày 18/10/2026 trong `DECISIONS.md`.
#
# **Bốn thứ của ảnh Strix CỐ Ý không chép**, nguồn `vendor/strix/containers/Dockerfile`:
#
# 1. người dùng `pentester` với `NOPASSWD:ALL` sudo, dòng 31-35. `make check-sandbox` phép 5 tới 7
#    khẳng định capability bị bỏ hết, và không có việc gì ở đây cần uid 0
# 2. `setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip` trên nmap, dòng 66. Nó đòi đúng
#    capability mà `sandbox/supervisor.py` bỏ bằng `--cap-drop ALL`, nên để lại là để lại một lời
#    hứa hỏng. nmap vẫn chạy được phần quét TCP connect, thứ không cần NET_RAW
# 3. `interactsh-client`, dòng 19. Nó gọi ra `interact.sh`, một hệ thống của **bên thứ ba**, và
#    phạm vi của đồ án là *"không có hệ thống của bên thứ ba nào"*. Addon proxy sẽ chặn, nhưng cài
#    nó vào là mời agent tiêu lượt vào một đường chết
# 4. `chromium`, `nodejs`, `npm`, `golang-go`, dòng 61-63. Mục tiêu là REST API rút từ đặc tả, và
#    `docs/PLAN.md:186` đã chốt bỏ phần web UI khỏi skill. Khoảng 1GB cho việc không dùng. Thêm lại
#    được nếu một run cho thấy cần, đúng điều kiện của dòng 288
#
# **Ghim theo digest, không theo tag.** Strix dùng `kalilinux/kali-rolling:latest` và
# `go install ...@latest`, tức ảnh của nó không dựng lại được y hệt sau một tháng. Ở đây ảnh nền là
# một đầu vào của phép đo, nên nó ghim bằng digest. Đổi digest là đổi `code_sha256`.
FROM kalilinux/kali-rolling@sha256:4be87f78671419c13dcf4f207ead1cfc0de178ea281b3f69c0f49b69ba4e79b1

# Hai bước, vì gói Kali đòi keyring mới trước khi `apt-get update` thứ hai chạy đúng.
RUN apt-get update \
    && apt-get install -y --no-install-recommends kali-archive-keyring \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl wget git \
        iproute2 iptables iputils-ping netcat-traditional \
        dnsutils whois net-tools \
        python3 python3-pip python3-venv \
        jq ripgrep parallel less procps file xxd unzip tar vim-tiny \
        gcc libc6-dev \
        nmap ncat \
        sqlmap nuclei subfinder naabu ffuf \
        john hashcat pocl-opencl-icd ocl-icd-libopencl1 \
        wordlists dirb \
    && rm -rf /var/lib/apt/lists/*

# CA cert của mitmproxy phải nằm sẵn ở sandbox/certs/ trước khi build. `make sandbox` lo việc chép.
# Không có nó thì mọi request HTTPS trong container hỏng, và theo docs/PLAN.md đó là cái bẫy làm mất
# nửa ngày.
COPY certs/mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy.crt
RUN update-ca-certificates

# **Bẫy thứ nhất của root FS chỉ đọc: wordlist nén.** Kali ship `rockyou.txt.gz`, và cách dùng
# thông thường là `gunzip` nó tại chỗ. Trong container này `/` là `--read-only` nên `gunzip` hỏng,
# và `/work` là tmpfs 64MB nên chép ra đó cũng không đủ chỗ cho 134MB. Nên giải nén **lúc build**,
# khi FS còn ghi được, và để lại bản đọc thẳng. Giữ cả bản nén cho công cụ nào đọc được `.gz`.
# Gói `wordlists` của Kali **chỉ** cho `rockyou.txt` cộng ba symlink sang john, nmap, sqlmap. Nó
# **không** có danh sách đường dẫn, thứ `ffuf` cần để dò endpoint đặc tả không khai. Nên thêm gói
# `dirb`, nó cho `/usr/share/wordlists/dirb/common.txt` khoảng 4600 dòng và `small.txt` khoảng 960.
# Strix giải chỗ này bằng cách **tải lúc chạy**, nguyên văn `<environment>` của nó: *"wordlists -
# Currently empty, but you should download wordlists here when you need"*. Ta không ra được mạng
# nên phải nướng vào ảnh. `seclists` thì bỏ, nó khoảng 1,5GB cho một lab 21 operation.
RUN if [ -f /usr/share/wordlists/rockyou.txt.gz ]; then \
        gunzip -k /usr/share/wordlists/rockyou.txt.gz; \
    fi \
    && ls -la /usr/share/wordlists/ | head -20

# **Bẫy thứ hai: nuclei tải template lúc chạy lần đầu.** Container không có default route và chỉ ra
# ngoài qua proxy tới host trong allowlist, nên lần tải đó **không bao giờ xong**, và triệu chứng là
# nuclei treo rồi báo không có template. Tải lúc build, đặt ngoài `$HOME` vì `$HOME` trỏ vào tmpfs
# và tmpfs sinh lại mỗi lần container khởi động.
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates
RUN nuclei -update-template-dir "$NUCLEI_TEMPLATES_DIR" -update-templates -silent \
    && find "$NUCLEI_TEMPLATES_DIR" -name '*.yaml' | wc -l

# **Bẫy thứ ba: công cụ crack cần ghi.** `john` ghi `$HOME/.john`, `hashcat` ghi `$HOME/.hashcat`
# cùng potfile. Mặc định `$HOME` là `/root`, nằm trên FS chỉ đọc, nên cả hai chết với một lỗi về
# quyền chứ một lỗi về mật khẩu, và đó là loại triệu chứng gây đi tìm sai chỗ. Trỏ `$HOME` vào
# `/work`, tức tmpfs ghi được của chính container.
#
# **`HOME` một mình KHÔNG đủ cho hashcat**, đo được 18/10/2026: nó đọc home từ `getpwuid` chứ từ
# `$HOME`, nên nó vẫn mở `/root/.local/share/hashcat/sessions/` và chết với
# `No such file or directory`, một thông điệp nói về file chứ về quyền, tức đúng loại triệu chứng
# gây đi tìm sai chỗ. Nó **có** đọc hai biến XDG, nên đặt cả hai.
# **`TMPDIR` cũng phải trỏ vào `/work`**, đo được 18/10/2026: `nuclei` chết ngay khi khởi tạo với
# `mkdir /tmp/nuclei...: read-only file system`, vì nó dựng thư mục tạm riêng cho dialer. Đây là
# loại lỗi nói về **hệ thống file** chứ về cái agent làm sai, nên không ai đoán ra được từ thông
# điệp. `/tmp` nằm trên FS chỉ đọc và cố ý vậy: chỗ ghi duy nhất là `/work`.
ENV HOME=/work \
    XDG_DATA_HOME=/work/.local/share \
    XDG_CACHE_HOME=/work/.cache \
    TMPDIR=/work

# Kho tin cậy của hệ thống không đủ: Python và một số công cụ đọc kho riêng.
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /work
CMD ["sleep", "infinity"]
