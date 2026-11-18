// Giao diện web của api-agent, mục 403 DECISIONS.md.
//
// JavaScript thuần, không bước build, không tải gì từ mạng. Mọi chữ đến từ máy chủ, kể cả tiêu đề
// lỗ hổng do agent đặt và dòng agent đang nghĩ, đều đi qua `textContent`, không qua `innerHTML`,
// vì chúng có thể mang chữ do mục tiêu kiểm thử điều khiển.
"use strict";

const $app = document.getElementById("app");
const MUC = ["critical", "high", "medium", "low"];
let hen = null;
// Mốc thế hệ của trang. Mỗi lần đổi trang tăng một. Một trang đang chờ `await` mà mốc đã đổi thì nó
// đã bị rời bỏ: không vẽ, không hẹn vòng hỏi tiếp, không tự chuyển trang. Bản đầu chỉ `clearTimeout`,
// nên rời trang đúng lúc một lần hỏi đang bay thì vòng hỏi chạy mãi và kéo người dùng đi chỗ khác.
let theHe = 0;
const conSong = (g) => g === theHe;

// ------------------------------------------------------------------------------- tiện ích

function h(tag, props, ...con) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "value") e.value = v;
    else if (k === "checked") e.checked = v;
    // CSP `style-src 'self'` chặn thuộc tính `style` gán bằng `setAttribute`, nhưng cho gán qua CSSOM.
    else if (k === "style") e.style.cssText = v;
    else e.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of con.flat()) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

// Thay toàn bộ con của `noi`. Trải mảng và bỏ giá trị rỗng như `h()`, vì `replaceChildren` gốc
// đổi một mảng thành chữ "[object HTMLDivElement]" chứ không trải nó.
function dat(noi, ...con) {
  noi.replaceChildren(
    ...con.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false && c !== ""),
  );
}

function thay(...con) {
  dat($app, ...con);
}

async function api(path, body) {
  const tuy = { credentials: "same-origin", headers: {} };
  if (body !== undefined) {
    tuy.method = "POST";
    tuy.headers["Content-Type"] = "application/json";
    tuy.body = JSON.stringify(body);
  }
  let r;
  try {
    r = await fetch(path, tuy);
  } catch (e) {
    return { ok: false, status: 0, data: { loi: "mất kết nối tới máy chủ api-agent" } };
  }
  let data = {};
  try {
    data = await r.json();
  } catch (e) {
    data = { loi: `máy chủ trả HTTP ${r.status}` };
  }
  return { ok: r.ok, status: r.status, data };
}

function thoiGian(giay) {
  const g = Math.max(0, Math.floor(giay));
  const hh = Math.floor(g / 3600);
  const mm = String(Math.floor((g % 3600) / 60)).padStart(2, "0");
  const ss = String(g % 60).padStart(2, "0");
  return hh ? `${hh}:${mm}:${ss}` : `${mm}:${ss}`;
}

function demMuc(dem) {
  return h(
    "div",
    { class: "dem" },
    dem.map((d) =>
      h("span", { class: d.so ? d.muc : "khong" }, h("span", { class: "so", text: d.so }), d.nhan),
    ),
  );
}

function baoLoi(noi, thongDiep) {
  dat(noi, thongDiep ? h("p", { class: "loi", text: thongDiep }) : "");
}

// ------------------------------------------------------------------------------- định tuyến

function giaiMa(x) {
  try {
    return decodeURIComponent(x);
  } catch (e) {
    return "";
  }
}

function dinhTuyen() {
  clearTimeout(hen);
  const g = ++theHe;
  const p = (location.hash || "#/").slice(2).split("/").map(giaiMa);
  if (p[0] === "moi") return trangCauHinh(p[1] || "", g);
  if (p[0] === "quet" && p[1]) return trangQuet(p[1], g);
  if (p[0] === "ket-qua" && p[1]) return trangKetQua(p[1], g);
  return trangDau(g);
}

window.addEventListener("hashchange", dinhTuyen);

// ------------------------------------------------------------------------------- trang đầu

async function trangDau(g) {
  thay(h("p", { class: "phu", text: "Đang tải…" }));
  const [runs, hoSo] = await Promise.all([api("/api/runs"), api("/api/ho-so")]);
  if (!conSong(g)) return;
  const khoi = [];
  if (runs.data.dang_chay) {
    khoi.push(
      h(
        "div",
        { class: "khoi" },
        h("p", {}, "Đang có một đợt quét chạy. ", h("a", { href: `#/quet/${runs.data.dang_chay}`, text: "Xem" })),
      ),
    );
  }
  const ds = (hoSo.data.ho_so || []).map((x) =>
    h(
      "tr",
      {},
      h("td", { text: x.ten }),
      h("td", { class: "ma", text: x.base_url || "" }),
      h("td", { class: "ma", text: x.spec || "" }),
      h("td", {}, h("a", { href: `#/moi/${encodeURIComponent(x.ten)}`, text: "Dùng" })),
    ),
  );
  khoi.push(
    h(
      "div",
      { class: "khoi" },
      h("h2", { text: "Quét mới" }),
      h("p", { class: "phu", text: "Bắt đầu từ file đặc tả OpenAPI của mục tiêu, hoặc dùng lại một hồ sơ đã lưu." }),
      h("div", { class: "nut" }, h("button", { class: "chinh", onclick: () => (location.hash = "#/moi"), text: "Quét mới" })),
      ds.length
        ? h(
            "table",
            { style: "margin-top:14px" },
            h("tr", {}, h("th", { text: "Hồ sơ" }), h("th", { text: "Mục tiêu" }), h("th", { text: "Đặc tả" }), h("th")),
            ds,
          )
        : "",
    ),
  );
  const dong = (runs.data.runs || []).map((r) =>
    h(
      "tr",
      {},
      h("td", { class: "ma", text: r.gio }),
      h("td", { text: r.app }),
      h("td", { text: r.ket_thuc === "done" ? "hoàn tất" : r.ket_thuc || "không rõ" }),
      h("td", { text: r.so_lo_hong }),
      h("td", {}, h("a", { href: `#/ket-qua/${encodeURIComponent(r.id)}`, text: "Xem" })),
    ),
  );
  khoi.push(
    h(
      "div",
      { class: "khoi" },
      h("h2", { text: "Đợt chạy gần đây" }),
      dong.length
        ? h(
            "table",
            {},
            h("tr", {}, h("th", { text: "Lúc" }), h("th", { text: "Mục tiêu" }), h("th", { text: "Kết thúc" }), h("th", { text: "Lỗ hổng" }), h("th")),
            dong,
          )
        : h("p", { class: "phu", text: "Chưa có đợt chạy nào." }),
    ),
  );
  thay(...khoi);
}

// ------------------------------------------------------------------------------- cấu hình

function o(nhan, input, goiY) {
  return h("div", {}, h("label", { text: nhan }), input, goiY ? h("p", { class: "phu", text: goiY }) : "");
}

async function trangCauHinh(tenHoSo, g) {
  const f = {
    spec: "",
    base_url: "",
    app: "",
    frameworks: [],
    dang_nhap: { method: "POST", path: "", truong_tai_khoan: "username", truong_mat_khau: "password", token_path: "token", content_type: "application/json" },
    header: "Bearer {token}",
    tai_khoan: [
      { ten: "user1", username: "", mat_khau: "", co_trong_env: false },
      { ten: "user2", username: "", mat_khau: "", co_trong_env: false },
      { ten: "admin", username: "", mat_khau: "", co_trong_env: false },
    ],
    max_turns: 300,
    max_concurrent: 4,
    xac_nhan_pham_vi: false,
  };
  let dacTa = null;
  let daLuu = "";
  let ketQuaKiem = null;

  const loiChung = h("div");
  const tomTat = h("div");
  const thanCauHinh = h("div");
  const khoiKiem = h("div");
  const oSpec = h("input", { type: "text", placeholder: "ví dụ targets/vampi/openapi3.yml", value: f.spec });

  function doiCauHinh() {
    daLuu = "";
    ketQuaKiem = null;
    veKiem();
  }

  async function docDacTa(giuForm) {
    // Đổi đặc tả là đổi cấu hình: hồ sơ đã lưu và bảng kiểm cũ không còn đúng. Bản đầu không xoá
    // chúng, nên nút "Bắt đầu quét" vẫn bật với hồ sơ cũ trong khi dòng xác nhận nói mục tiêu mới.
    doiCauHinh();
    baoLoi(loiChung, "");
    const r = await api("/api/dac-ta", { spec: oSpec.value });
    if (!conSong(g)) return;
    if (!r.ok) {
      dacTa = null;
      dat(tomTat, h("p", { class: "loi", text: r.data.loi }));
      dat(thanCauHinh);
      return;
    }
    dacTa = r.data;
    f.spec = dacTa.spec;
    if (!giuForm) {
      f.base_url = dacTa.servers[0] || "";
      f.app = dacTa.app;
      f.frameworks = [...dacTa.goi_y_framework];
      if (dacTa.dang_nhap.length) f.dang_nhap = { ...dacTa.dang_nhap[0] };
      f.header = dacTa.header;
    }
    const coChe = dacTa.co_che.map((c) => `${c.ten} (${c.mo_ta})${c.ho_tro ? "" : ", chưa hỗ trợ"}`).join(", ");
    dat(tomTat,
      h("p", {}, h("strong", { text: `${dacTa.tieu_de} ${dacTa.phien_ban}`.trim() }), `. ${dacTa.so_operation} operation, ${dacTa.so_can_xac_thuc} cần xác thực.`),
      coChe ? h("p", { class: "phu", text: `Xác thực: ${coChe}.` }) : "",
    );
    veCauHinh();
  }

  function veCauHinh() {
    // Mục tiêu
    const oBase = h("input", { type: "text", value: f.base_url, list: "servers", oninput: (e) => { f.base_url = e.target.value.trim(); capNhatPhamVi(); doiCauHinh(); } });
    const dsServer = h("datalist", { id: "servers" }, dacTa.servers.map((s) => h("option", { value: s })));
    const oApp = h("input", { type: "text", value: f.app, oninput: (e) => { f.app = e.target.value.trim(); doiCauHinh(); } });
    const fw = h(
      "div",
      { class: "fw" },
      dacTa.frameworks.map((ten) =>
        h(
          "label",
          {},
          h("input", {
            type: "checkbox",
            checked: f.frameworks.includes(ten),
            onchange: (e) => {
              f.frameworks = e.target.checked ? [...f.frameworks, ten] : f.frameworks.filter((x) => x !== ten);
              doiCauHinh();
            },
          }),
          ten + (dacTa.goi_y_framework.includes(ten) ? " (gợi ý)" : ""),
        ),
      ),
    );

    // Đăng nhập
    const dn = f.dang_nhap;
    const oDn = (k, nhan) => o(nhan, h("input", { type: "text", value: dn[k], oninput: (e) => { dn[k] = e.target.value.trim(); doiCauHinh(); } }));
    const nguon = dacTa.dang_nhap.length
      ? `Dò từ đặc tả: ${dacTa.dang_nhap[0].method} ${dacTa.dang_nhap[0].path}. Sửa nếu không đúng.`
      : "Không dò được operation đăng nhập trong đặc tả, điền tay.";
    const oKieu = h(
      "select",
      { onchange: (e) => { dn.content_type = e.target.value; doiCauHinh(); } },
      h("option", { value: "application/json", text: "JSON" }),
      h("option", { value: "application/x-www-form-urlencoded", text: "form" }),
    );
    oKieu.value = dn.content_type.startsWith("application/x-www-form") ? "application/x-www-form-urlencoded" : "application/json";

    // Tài khoản
    const dsTk = h("div");
    function veTk() {
      dat(dsTk,
        h("div", { class: "tk phu" }, h("span", { text: "Tên" }), h("span", { text: "Tài khoản" }), h("span", { text: "Mật khẩu" }), h("span")),
        f.tai_khoan.map((t, i) =>
          h(
            "div",
            { class: "tk" },
            h("input", { type: "text", value: t.ten, "aria-label": "tên danh tính", oninput: (e) => { t.ten = e.target.value.trim(); doiCauHinh(); } }),
            h("input", { type: "text", value: t.username, "aria-label": "tài khoản", autocomplete: "off", oninput: (e) => { t.username = e.target.value.trim(); doiCauHinh(); } }),
            h("input", {
              type: "password",
              value: t.mat_khau,
              "aria-label": "mật khẩu",
              autocomplete: "new-password",
              placeholder: t.co_trong_env ? "lấy từ biến môi trường" : "",
              oninput: (e) => { t.mat_khau = e.target.value; ketQuaKiem = null; veKiem(); },
            }),
            h("button", { type: "button", title: "Bỏ tài khoản này", onclick: () => { f.tai_khoan.splice(i, 1); veTk(); doiCauHinh(); }, text: "Bỏ" }),
          ),
        ),
        h("div", { class: "nut" }, h("button", { type: "button", onclick: () => { f.tai_khoan.push({ ten: `user${f.tai_khoan.length + 1}`, username: "", mat_khau: "" }); veTk(); doiCauHinh(); }, text: "Thêm tài khoản" })),
      );
    }
    veTk();

    // Phạm vi
    const chuPhamVi = h("span");
    function capNhatPhamVi() {
      chuPhamVi.textContent = `Tôi sở hữu ${f.base_url || "mục tiêu này"}, hoặc được uỷ quyền bằng văn bản để kiểm thử nó.`;
    }
    capNhatPhamVi();
    const oPhamVi = h("input", { type: "checkbox", checked: f.xac_nhan_pham_vi, onchange: (e) => { f.xac_nhan_pham_vi = e.target.checked; doiCauHinh(); } });

    const nutLuu = h("button", { class: "chinh", type: "button", onclick: luuVaKiem, text: "Lưu hồ sơ và kiểm trước" });

    dat(thanCauHinh,
      h(
        "div",
        { class: "khoi" },
        h("h2", { text: "2. Mục tiêu" }),
        o("Địa chỉ", h("span", {}, oBase, dsServer), `Phải nằm trong servers của đặc tả: ${dacTa.servers.join(", ") || "không khai"}.`),
        o("Tên hồ sơ", oApp),
        h("label", { text: "Tri thức theo framework phía máy chủ" }),
        fw,
      ),
      h(
        "div",
        { class: "khoi" },
        h("h2", { text: "3. Đăng nhập" }),
        h("p", { class: "phu", text: nguon }),
        h("div", { class: "hang" }, oDn("method", "Phương thức"), oDn("path", "Đường dẫn"), o("Kiểu thân", oKieu)),
        h("div", { class: "hang" }, oDn("truong_tai_khoan", "Trường tài khoản"), oDn("truong_mat_khau", "Trường mật khẩu"), oDn("token_path", "Đường tới token")),
        h(
          "details",
          {},
          h("summary", { text: "Nâng cao" }),
          o("Khuôn header Authorization", h("input", { type: "text", value: f.header, oninput: (e) => { f.header = e.target.value; doiCauHinh(); } })),
        ),
      ),
      h(
        "div",
        { class: "khoi" },
        h("h2", { text: "4. Tài khoản thử nghiệm" }),
        h("p", { class: "phu", text: "Ít nhất hai tài khoản cùng vai thường để thử truy cập chéo, thêm một tài khoản quản trị nếu có. Mật khẩu chỉ giữ trong bộ nhớ của phiên này, không ghi ra file." }),
        dsTk,
      ),
      h(
        "div",
        { class: "khoi" },
        h("h2", { text: "5. Giới hạn" }),
        o(
          "Trần số lượt",
          h("input", { type: "number", min: 1, value: f.max_turns, oninput: (e) => { f.max_turns = e.target.value === "" ? null : Number(e.target.value); doiCauHinh(); } }),
          "Tham khảo: VAmPI 14 operation dùng trung vị 99 lượt và 31 phút. Đặc tả nhiều operation hơn cần nhiều lượt hơn.",
        ),
        h(
          "details",
          {},
          h("summary", { text: "Nâng cao" }),
          o("Số chuyên gia chạy song song tối đa", h("input", { type: "number", min: 1, value: f.max_concurrent, oninput: (e) => { f.max_concurrent = e.target.value === "" ? null : Number(e.target.value); doiCauHinh(); } })),
        ),
      ),
      h(
        "div",
        { class: "khoi" },
        h("h2", { text: "6. Phạm vi" }),
        h("label", { class: "dong" }, oPhamVi, chuPhamVi),
        h("div", { class: "nut" }, nutLuu),
      ),
      khoiKiem,
    );
    veKiem();
  }

  function matKhau() {
    const m = {};
    for (const t of f.tai_khoan) if (t.ten && t.mat_khau) m[t.ten] = t.mat_khau;
    return m;
  }

  async function luuVaKiem(_e, ghiDe) {
    baoLoi(loiChung, "");
    const than = { ...f, tai_khoan: f.tai_khoan.map((t) => ({ ten: t.ten, username: t.username })), ghi_de: Boolean(ghiDe) };
    const r = await api("/api/ho-so", than);
    if (!conSong(g)) return;
    if (r.status === 409 && r.data.ton_tai) {
      if (window.confirm(`Đã có hồ sơ ${f.app}. Ghi đè?`)) return luuVaKiem(null, true);
      return;
    }
    if (!r.ok) return baoLoi(loiChung, r.data.loi);
    daLuu = r.data.ten;
    await kiem();
  }

  async function kiem() {
    dat(khoiKiem, h("div", { class: "khoi" }, h("p", { class: "phu", text: "Đang kiểm: đặc tả, mục tiêu, đăng nhập từng tài khoản, môi trường chạy…" })));
    const r = await api("/api/kiem", { ho_so: daLuu, mat_khau: matKhau() });
    if (!conSong(g)) return;
    if (!r.ok) {
      ketQuaKiem = null;
      dat(khoiKiem, h("div", { class: "khoi" }, h("p", { class: "loi", text: r.data.loi })));
      return;
    }
    ketQuaKiem = r.data;
    veKiem();
  }

  function veKiem() {
    if (!daLuu || !ketQuaKiem) {
      dat(khoiKiem);
      return;
    }
    const kh = { dat: "✓", canh_bao: "!", hong: "✗" };
    const giuKin = ketQuaKiem.dong.some((d) => d.ten === "Tập giữ kín");
    const oGiuKin = h("input", { type: "checkbox" });
    const loiQuet = h("div");
    const nutQuet = h("button", { class: "chinh", type: "button", disabled: ketQuaKiem.co_hong, text: "Bắt đầu quét" });
    nutQuet.addEventListener("click", async () => {
      nutQuet.disabled = true;
      const r = await api("/api/quet", { ho_so: daLuu, mat_khau: matKhau(), cho_phep_giu_kin: oGiuKin.checked });
      if (!conSong(g)) return;
      if (!r.ok) {
        nutQuet.disabled = false;
        if (r.data.id) return (location.hash = `#/quet/${r.data.id}`);
        return baoLoi(loiQuet, r.data.loi);
      }
      location.hash = `#/quet/${r.data.id}`;
    });
    dat(khoiKiem,
      h(
        "div",
        { class: "khoi" },
        h("h2", { text: "7. Kiểm trước khi chạy" }),
        h(
          "table",
          {},
          ketQuaKiem.dong.map((d) =>
            h(
              "tr",
              {},
              h("td", { class: d.trang_thai, text: kh[d.trang_thai] || "?" }),
              h("td", { text: d.ten }),
              h("td", {}, d.chi_tiet, d.cach_sua && d.trang_thai !== "dat" ? h("div", { class: "phu", text: `Cách sửa: ${d.cach_sua}` }) : ""),
            ),
          ),
        ),
        ketQuaKiem.co_hong
          ? h("p", { class: "loi", text: "Có bước kiểm hỏng. Sửa theo gợi ý rồi kiểm lại." })
          : h("p", { text: `Đợt quét gửi request tấn công thật tới ${f.base_url} và dùng hạn mức model.` }),
        giuKin ? h("label", { class: "dong" }, oGiuKin, "Chạy trên tập giữ kín của đồ án. Đã ghi một mục DECISIONS.md cho lần chạy này.") : "",
        h("div", { class: "nut" }, nutQuet, h("button", { type: "button", onclick: kiem, text: "Kiểm lại" })),
        loiQuet,
      ),
    );
  }

  thay(
    h("h1", { text: tenHoSo ? `Hồ sơ ${tenHoSo}` : "Quét mới" }),
    loiChung,
    h(
      "div",
      { class: "khoi" },
      h("h2", { text: "1. Đặc tả OpenAPI" }),
      o("Đường dẫn tới file đặc tả, JSON hoặc YAML", oSpec, "Tương đối theo thư mục của api-agent, hoặc đường dẫn tuyệt đối."),
      h("div", { class: "nut" }, h("button", { type: "button", onclick: () => docDacTa(false), text: "Đọc đặc tả" })),
      tomTat,
    ),
    thanCauHinh,
  );
  oSpec.addEventListener("keydown", (e) => {
    if (e.key === "Enter") docDacTa(false);
  });

  if (tenHoSo) {
    const r = await api(`/api/ho-so/${encodeURIComponent(tenHoSo)}`);
    if (!conSong(g)) return;
    if (!r.ok) return baoLoi(loiChung, r.data.loi);
    const x = r.data;
    Object.assign(f, {
      spec: x.spec,
      base_url: x.base_url,
      app: x.app,
      frameworks: x.frameworks,
      dang_nhap: x.dang_nhap,
      header: x.header,
      tai_khoan: x.tai_khoan.map((t) => ({ ...t, mat_khau: "" })),
      max_turns: x.max_turns,
      max_concurrent: x.max_concurrent,
    });
    oSpec.value = x.spec;
    await docDacTa(true);
  }
}

// ------------------------------------------------------------------------------- đang quét

function trangQuet(id, g) {
  const tieuDe = h("h1", { text: "Đang quét" });
  const dong = h("p", { class: "phu" });
  const tienDo = h("div", { class: "tien-do" });
  const khoiLo = h("div");
  const nghi = h("div");
  const hoatDong = h("table", { class: "hd xep" });
  const loi = h("div");
  const nutDung = h("button", { type: "button", text: "Dừng an toàn" });
  nutDung.addEventListener("click", async () => {
    if (!window.confirm("Dừng đợt quét? Kết quả đã có vẫn được giữ và vẫn ra báo cáo.")) return;
    nutDung.disabled = true;
    const r = await api(`/api/dot/${encodeURIComponent(id)}/dung`, {});
    if (!conSong(g)) return;
    if (!r.ok) {
      // Bật lại: nút này là đường dừng duy nhất trên trang cho một run thật.
      nutDung.disabled = false;
      baoLoi(loi, r.data.loi);
    }
  });

  thay(
    tieuDe,
    dong,
    h("div", { class: "nut", style: "margin:0 0 16px" }, nutDung),
    loi,
    h("div", { class: "khoi" }, h("h2", { text: "Tiến độ" }), tienDo),
    h("div", { class: "khoi" }, h("h2", { text: "Lỗ hổng" }), khoiLo),
    h("div", { class: "khoi" }, h("h2", { text: "Hoạt động gần đây" }), nghi, hoatDong),
  );

  function thanh(so, tong) {
    const pt = tong ? Math.min(100, (100 * so) / tong) : 0;
    return h("div", { class: "thanh" }, h("div", { style: `width:${pt.toFixed(1)}%` }));
  }

  async function vong() {
    if (!conSong(g)) return;
    const r = await api(`/api/dot/${encodeURIComponent(id)}`);
    if (!conSong(g)) return;
    if (!r.ok) {
      baoLoi(loi, r.data.loi);
      // 404 là không có đợt chạy này, hỏi tiếp không đổi được gì. Lỗi khác có thể là mất kết nối.
      if (r.status !== 404) hen = setTimeout(vong, 3000);
      return;
    }
    const d = r.data;
    if (d.trang_thai === "xong") {
      location.replace(`#/ket-qua/${encodeURIComponent(id)}`);
      return;
    }
    tieuDe.textContent = d.muc_tieu ? `Đang quét ${d.muc_tieu}` : "Đang quét";
    dong.textContent = `${d.base_url || ""} · model ${d.model || ""} · ${thoiGian(d.giay || 0)}`;
    if (d.trang_thai === "hong") {
      nutDung.disabled = true;
      dat(loi,
        h("p", { class: "loi", text: "Đợt chạy hỏng trước khi kịp ghi kết quả. Dòng lỗi cuối:" }),
        h("pre", { class: "phu", text: (d.loi || []).join("\n") }),
      );
      return;
    }
    if (d.trang_thai === "dung_bao_cao") {
      nutDung.disabled = true;
      baoLoi(loi, "");
      dat(loi, h("p", { text: "Đợt quét đã dừng, đang dựng báo cáo…" }));
    } else if (d.trang_thai === "dang_dung") {
      dat(loi, h("p", { class: "phu", text: "Đang dừng, chờ agent ghi xong kết quả." }));
    }
    const a = d.anh;
    if (a) {
      const reqChu = `${a.request ?? 0} request` + (a.request_chan ? `, ${a.request_chan} bị proxy chặn` : "");
      const cg = a.chuyen_gia ? `${a.chuyen_gia} chuyên gia, ${a.chuyen_gia_dang_chay} đang chạy` : "chưa giao việc cho chuyên gia";
      dat(tienDo,
        h("span", { text: "Lượt" }), thanh(a.luot, a.max_turns), h("span", { class: "phu", text: `${a.luot} / ${a.max_turns}` }),
        h("span", { text: "Độ phủ" }), thanh(a.op_cham, a.op_tong), h("span", { class: "phu", text: `${a.op_cham} / ${a.op_tong} operation` }),
        h("span", { text: "Request" }), h("span", { class: "rong", text: reqChu }),
        h("span", { text: "Agent" }), h("span", { class: "rong", text: cg }),
        h("span", { text: "Danh tính" }), h("span", { class: "rong", text: (a.danh_tinh || []).join(", ") || "chưa dùng" }),
      );
      dat(khoiLo,
        demMuc(a.dem || []),
        (a.lo_hong || []).length
          ? h(
              "table",
              { class: "xep" },
              a.lo_hong.map((x) =>
                h(
                  "tr",
                  {},
                  h("td", { class: `muc ${x.muc}`, text: x.nhan_muc }),
                  h("td", {}, h("span", { class: "the", text: x.lop })),
                  h("td", {}, x.tieu_de, x.nghi_van ? h("span", { class: "the", style: "margin-left:6px", text: "nghi vấn" }) : ""),
                ),
              ),
            )
          : h("p", { class: "phu", text: "Chưa có lỗ hổng nào được nộp." }),
      );
      dat(nghi, a.suy_nghi ? h("div", { class: "nghi" }, h("strong", { text: "Agent: " }), a.suy_nghi) : "");
      dat(hoatDong,
        ...(a.hoat_dong || []).map((x) =>
          h("tr", {}, h("td", { class: "gio", text: x.gio }), h("td", { class: "ai", text: x.ai }), h("td", { text: x.viec })),
        ),
      );
      if (a.loi_kho) baoLoi(loi, a.loi_kho);
    }
    hen = setTimeout(vong, 1000);
  }
  vong();
}

// ------------------------------------------------------------------------------- kết quả

async function trangKetQua(id, g) {
  thay(h("p", { class: "phu", text: "Đang tải kết quả…" }));
  const r = await api(`/api/ket-qua/${encodeURIComponent(id)}`);
  if (!conSong(g)) return;
  if (!r.ok) {
    thay(h("p", { class: "loi", text: r.data.loi }));
    return;
  }
  const k = r.data;
  thay(
    h("h1", { text: k.hoan_tat ? "Kiểm thử hoàn tất" : "Kết thúc sớm" }),
    k.hoan_tat ? "" : h("p", { class: "canh_bao", text: k.cau_dung }),
    h(
      "div",
      { class: "khoi" },
      demMuc(k.dem),
      h(
        "dl",
        { class: "tom-tat" },
        h("dt", { text: "Mục tiêu" }), h("dd", { text: `${k.muc_tieu}, ${k.base_url}` }),
        h("dt", { text: "Lỗ hổng" }), h("dd", { text: `${k.tong}, trong đó ${k.xac_nhan} đã xác nhận` }),
        h("dt", { text: "Đợt chạy" }), h("dd", { text: `${k.thoi_luong}, ${k.so_request} request, ${k.luot} lượt` }),
        h("dt", { text: "Chi phí" }), h("dd", { class: "phu", text: k.chi_phi }),
      ),
      h(
        "div",
        { class: "nut" },
        h("a", { href: k.html, target: "_blank", rel: "noopener", text: "Mở báo cáo trong tab mới" }),
        h("a", { href: k.md, text: "Tải bản Markdown" }),
      ),
    ),
    h("iframe", { class: "bao-cao", src: k.html, title: "Báo cáo kiểm thử", sandbox: "" }),
  );
}

dinhTuyen();
