"""Đọc đặc tả OpenAPI 3.x, dựng inventory operation.

Module thuần Python, không biết gì về LLM. Đây là nguồn sự thật cho mọi thứ **đếm được**:
ma trận độ phủ ở chặng 2, đồ thị quan hệ tài nguyên, và mục kiểm chứng 4 của `docs/PLAN.md`
đòi số operation ở đây khớp với số operation trong file đặc tả.

Chỗ này khác Strix có chủ ý. `vendor/strix/strix/utils/api_spec.py:1-12` nói rõ nó **cố ý
không parse contract**, nó chỉ nhận dạng file và rút base URL, rồi để agent tự đọc file
thô trong sandbox. Cách đó không mất gì vì model thấy nguyên bản, nhưng nó cũng không cho
ai chứng minh độ phủ bằng máy. Ta cần chứng minh được, nên ta parse. Đổi lại phải nhận một
ràng buộc: **trường nào `Operation` không giữ là trường đã biến mất khỏi hệ thống.**

Bốn việc module này làm thay cho phần còn lại:

- giải `$ref` và gộp `allOf`, để mỗi operation có schema phẳng dùng được ngay
- gộp tham số mức path với tham số mức operation theo luật ghi đè của OpenAPI
- phân giải một request cụ thể về đúng một operation, theo luật ưu tiên của OpenAPI
- giữ response schema, nguyên liệu của đồ thị quan hệ tài nguyên
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

# Các khoá trong path item là method thật. Mọi khoá khác (summary, description, servers,
# parameters, x-*) không phải operation và không được đếm.
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")

DEFAULT_PORTS = {"http": 80, "https": 443}

ParamLocation = str  # "path", "query", "header", "cookie"


class SpecError(Exception):
    """Đặc tả sai hoặc không đọc được. Thông điệp phải đủ để người sửa file biết sửa ở đâu."""


@dataclass(frozen=True, slots=True)
class Param:
    name: str
    location: ParamLocation
    required: bool
    schema: dict[str, Any]
    example: Any = None

    @property
    def ident(self) -> tuple[str, str]:
        """Khoá định danh một tham số theo OpenAPI: cặp tên cộng vị trí."""
        return (self.name, self.location)


@dataclass(frozen=True, slots=True)
class Body:
    content_type: str
    required: bool
    schema: dict[str, Any]
    example: Any = None

    def field_names(self) -> tuple[str, ...]:
        """Tên các trường ở mọi độ sâu của thân request.

        Dùng để kiểm `parameter` của một dòng ground truth có trỏ tới thứ có thật hay không:
        mass assignment và BOPLA lợi dụng một **trường trong thân**, không phải một tham số
        theo vị trí, nên thiếu hàm này thì mọi dòng ground truth của hai lớp đó không kiểm
        được và một lỗi chính tả trong đáp án sẽ không khớp với finding nào.

        Schema không khai trường nào thì đọc tên từ `example` của media type, xem `_ten_tu_vi_du`.
        """
        return tuple(sorted(_field_names(self.schema) or _ten_tu_vi_du(self.example)))


@dataclass(frozen=True, slots=True)
class ResponseSpec:
    """Schema của một response. Nguyên liệu để suy ra quan hệ tài nguyên.

    Đồ thị quan hệ (MT3) suy từ chỗ tên trường trong response của operation này trùng với
    path parameter của operation kia. Không giữ response schema thì MT3 không có gì để suy.
    """

    status: str
    content_type: str
    schema: dict[str, Any]
    example: Any = None

    def field_names(self) -> tuple[str, ...]:
        """Tên các trường ở mọi độ sâu, dùng để dò quan hệ với path parameter."""
        return tuple(sorted(_field_names(self.schema) or _ten_tu_vi_du(self.example)))


@dataclass(frozen=True, slots=True)
class SecurityRequirement:
    """Một lựa chọn trong `security`. Các scheme bên trong là AND, giữa các lựa chọn là OR.

    Giữ cả cấu trúc lẫn scope vì đây là chỗ đặc tả trao ranh giới quyền, và BFLA là lớp lỗ
    hổng ưu tiên số một của đồ án. Làm phẳng thành một danh sách tên thì `[{a},{b}]` (một
    cái là đủ) và `[{a,b}]` (phải có cả hai) trông giống nhau.
    """

    schemes: tuple[tuple[str, tuple[str, ...]], ...]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(name for name, _ in self.schemes)


# Ba trạng thái khai xác thực, thêm 18/10/2026. `security` rỗng mang **hai** nghĩa khác nhau trong
# OpenAPI: một operation **cố ý** ghi `security: []` để ghi đè auth toàn cục, và một operation
# **không nói gì** trong một đặc tả cũng không có `security` toàn cục. Cái đầu là tuyên bố của
# hợp đồng, cái sau là chỗ đặc tả thiếu. Trước hôm nay cả hai ra cùng một tuple rỗng, và
# `agent/tools.py` in cả hai thành `security: []`.
#
# Đo được trên run thật: `runs/demo-20261013/vampi-full-co_lo_hong/lan-2` loại nhãn `BFLA` cho
# `GET /createdb` vì "đặc tả tự khai `security: []`", trong khi `targets/vampi/openapi3.yml:16-24`
# không khai gì, nên lượt đó mất dòng `vampi-10`. Xem mục `[ĐỀ XUẤT]` 13/10/2026 trong
# `DECISIONS.md`.
#
# Giá trị là chuỗi đọc được, vì nó đi thẳng tới model qua `spec_operation`.
AUTH_KHAI = {
    "co_yeu_cau": "đặc tả khai operation này cần xác thực",
    "tuong_minh_rong": "đặc tả khai tường minh operation này không cần xác thực (security: [])",
    "khong_khai": "đặc tả không nói gì về xác thực của operation này",
}


@dataclass(frozen=True, slots=True)
class Operation:
    method: str
    path: str
    operation_id: str
    has_declared_id: bool
    parameters: tuple[Param, ...]
    bodies: tuple[Body, ...]
    responses: tuple[ResponseSpec, ...]
    security: tuple[SecurityRequirement, ...]
    summary: str
    deprecated: bool = False
    # Đặc tả nói gì về xác thực của operation này, ba trạng thái. Xem `AUTH_KHAI`.
    auth_khai: str = "khong_khai"

    @property
    def key(self) -> str:
        """Khoá dùng xuyên suốt hệ thống. Ưu tiên operationId vì nó ổn định hơn đường dẫn."""
        return self.operation_id

    @property
    def request_body(self) -> Body | None:
        """Thân request ưu tiên JSON. Các content type khác vẫn còn trong `bodies`."""
        for body in self.bodies:
            if body.content_type == "application/json":
                return body
        return self.bodies[0] if self.bodies else None

    @property
    def security_names(self) -> tuple[str, ...]:
        """Tên mọi scheme xuất hiện, đã khử trùng. Mất cấu trúc AND và OR."""
        ten: list[str] = []
        for req in self.security:
            ten.extend(req.names)
        return tuple(dict.fromkeys(ten))

    @property
    def path_params(self) -> tuple[str, ...]:
        return tuple(p.name for p in self.parameters if p.location == "path")

    def parameter_surface(self) -> tuple[frozenset[str], frozenset[str]]:
        """Tên trường mà đặc tả khai cho operation này, tách làm hai bề mặt.

        Trả về `(request, response)`. Đây là **định nghĩa duy nhất** của "tham số hợp lệ" trong
        repo, và nó tồn tại vì trước đó có **hai** định nghĩa lệch nhau: `tools/finding.py` chỉ
        đọc `properties` tầng một của thân request, còn `tools/ground_truth.py` đệ quy mọi độ sâu
        rồi cộng cả bề mặt response. Hệ quả là hai dòng đáp án đúng nội dung mà bên nộp finding
        từ chối, tức tỷ lệ phát hiện đúng của một lớp bị chặn ở 0 bởi kiến trúc. Xem mục `[VỠ]`
        ngày 30/09/2026 trong `DECISIONS.md`.

        Hai bề mặt phải tách nhau vì chúng trả lời hai câu khác nhau:

        - **request** là chỗ mass assignment ghi vào. Một tên **ngoài** bề mặt này là ứng viên
          shadow parameter, tức đúng thứ đề cương mục 3 đã sửa để cho phép thử
        - **response** là chỗ lộ dữ liệu thừa trỏ vào. Một tên chỉ có ở đây thì vẫn là tên đặc
          tả khai, nên nó không phải shadow

        Strix không có gì tương đương, tra ngày 30/09/2026: `strix/tools/reporting/tool.py:156-166`
        cho thấy report của nó **không có trường tham số nào**, chỉ có `target` là một URL, còn tên
        tham số nằm trong văn xuôi của `title` và `description`, ví dụ nguyên văn ở `:1147` là
        "Reflected XSS in /search q parameter". Nghĩa là Strix không bao giờ kiểm được tên tham số,
        và đó chính là lý do nó phải khử trùng lặp bằng một lượt LLM. Bài học đi ngược: giữ tham số
        thành một trường có kiểu là điều kiện để kiểm được, nên chỗ phải sửa là hai định nghĩa
        lệch nhau, không phải bản thân cái trường.
        """
        request = {p.name for p in self.parameters}
        for body in self.bodies:
            request |= set(body.field_names())
        response: set[str] = set()
        for r in self.responses:
            response |= set(r.field_names())
        return frozenset(request), frozenset(response)

    def matches(self, method: str, path: str) -> bool:
        """Đường dẫn này có khớp khuôn của operation này không.

        **Không dùng trực tiếp để buộc bằng chứng.** Một đường dẫn có thể khớp nhiều
        operation cùng lúc, ví dụ `/users/v1/_debug` khớp cả khuôn `/users/v1/{username}`.
        Dùng `Spec.match_request` để phân giải theo luật ưu tiên.
        """
        if method.lower() != self.method.lower():
            return False
        clean = _clean_path(path)
        return re.fullmatch(_path_regex(self.path), clean) is not None

    def specificity(self) -> tuple[int, ...]:
        """Độ cụ thể theo từng đoạn đường dẫn, càng nhỏ càng cụ thể.

        OpenAPI quy định đường dẫn cụ thể thắng đường dẫn có biến, xét từ trái sang phải.
        """
        return tuple(1 if _is_template(seg) else 0 for seg in _segments(self.path))


class Spec:
    def __init__(self, doc: dict[str, Any]) -> None:
        self._doc = doc
        self._check_version()

        info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
        self.title: str = str(info.get("title", "")) if info else ""
        self.version: str = str(info.get("version", "")) if info else ""

        self.servers: tuple[str, ...] = _servers(doc.get("servers"))
        self.base_paths: tuple[str, ...] = _base_paths(self.servers)

        components = doc.get("components") or {}
        self.security_schemes: dict[str, Any] = dict(components.get("securitySchemes") or {})
        self.operations: tuple[Operation, ...] = tuple(self._build_operations())
        if not self.operations:
            # Hỏng sớm. Gõ sai đường dẫn spec sang một file YAML khác có khoá `openapi` thì
            # run vẫn khởi động, tốn hạn mức, và mục kiểm chứng 4 "khớp" vì 0 bằng 0.
            raise SpecError(
                "đặc tả không có operation nào. Kiểm lại `paths`: nó rỗng, thiếu hẳn, hoặc "
                "chỉ chứa `$ref` tới pathItem mà module này chưa giải"
            )
        self._by_key = _index_by_key(self.operations)

    # dựng

    @classmethod
    def from_dict(cls, doc: dict[str, Any]) -> Spec:
        return cls(doc)

    @classmethod
    def from_file(cls, path: str | Path) -> Spec:
        """Đọc đặc tả từ file JSON hoặc YAML.

        VAmPI phát hành `openapi3.yml`, và mục kiểm chứng 1 với 4 đều chạy trên file đó.
        JSON là tập con của YAML nên một bộ đọc lo được cả hai, nhưng vẫn thử JSON trước
        vì nó nhanh hơn và báo lỗi rõ hơn.
        """
        p = Path(path)
        try:
            raw = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise SpecError(f"không đọc được file đặc tả {p}: {exc}") from exc

        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            try:
                doc = yaml.safe_load(raw)
            except yaml.YAMLError as exc:
                raise SpecError(
                    f"file đặc tả {p} không phải JSON cũng không phải YAML hợp lệ: {exc}"
                ) from exc

        if not isinstance(doc, dict):
            raise SpecError(f"file đặc tả {p} phải là một object ở mức trên cùng")
        return cls(doc)

    def _check_version(self) -> None:
        version = str(self._doc.get("openapi", ""))
        if not version.startswith("3"):
            khai_bao = version or self._doc.get("swagger") or "không rõ"
            raise SpecError(f"chỉ nhận OpenAPI 3.x, đặc tả này khai {khai_bao!r}")

    # tra cứu

    def by_key(self, key: str) -> Operation:
        op = self._by_key.get(key)
        if op is None:
            raise SpecError(f"không có operation nào mang khoá {key!r}")
        return op

    def keys(self) -> list[str]:
        return [op.key for op in self.operations]

    def __contains__(self, key: object) -> bool:
        return key in self._by_key

    def match_request(self, method: str, path: str) -> Operation | None:
        """Phân giải một request cụ thể về đúng một operation.

        Hai việc mà `Operation.matches` một mình không làm được:

        1. **Luật ưu tiên.** `/users/v1/_debug` khớp cả khuôn `/users/v1/{username}`. Trên
           VAmPI thì `_debug` là endpoint rò toàn bộ user, một lỗ hổng riêng biệt. Nhận
           nhầm nó thành operation kia là vừa gán sai bằng chứng vừa đánh dấu sai ô độ phủ
        2. **Cắt base path.** `servers` có thể là `http://host/api/v3`, lúc đó request thật
           là `/api/v3/pets/7` còn khuôn trong `paths` là `/pets/{id}`
        """
        for candidate in self._candidate_paths(path):
            khop = [op for op in self.operations if op.matches(method, candidate)]
            if khop:
                return min(khop, key=lambda op: (op.specificity(), op.path))
        return None

    def _candidate_paths(self, path: str) -> list[str]:
        """Đường dẫn cần thử, bản đã cắt base path trước bản nguyên vẹn."""
        clean = _clean_path(path)
        ra: list[str] = []
        for base in self.base_paths:
            if clean.startswith(base):
                ra.append(_clean_path(clean[len(base) :]))
        ra.append(clean)
        return list(dict.fromkeys(ra))

    # giải ref

    def _deref(self, ref: str, chain: tuple[str, ...] = ()) -> dict[str, Any]:
        """Theo một chuỗi `$ref` trỏ thẳng sang nhau. Gặp vòng thì báo lỗi."""
        if ref in chain:
            duong = " -> ".join([*chain, ref])
            raise SpecError(f"`$ref` chạy vòng không có điểm dừng: {duong}")
        if not ref.startswith("#/"):
            raise SpecError(f"chỉ hỗ trợ `$ref` trong cùng file, gặp {ref!r}")

        node: Any = self._doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(node, dict) or part not in node:
                raise SpecError(f"`$ref` trỏ tới chỗ không tồn tại: {ref}")
            node = node[part]
        if not isinstance(node, dict):
            raise SpecError(f"`$ref` {ref} phải trỏ tới một object")
        if "$ref" in node:
            return self._deref(str(node["$ref"]), (*chain, ref))
        return node

    def _expand(self, node: Any, seen: frozenset[str] = frozenset()) -> Any:
        """Giải đệ quy mọi `$ref` và gộp mọi `allOf`.

        Schema tự trỏ vào chính nó là hợp lệ, ví dụ cây thư mục. Gặp lại một `$ref` đã mở
        trên cùng nhánh thì dừng và để lại dấu, không mở tiếp và cũng không báo lỗi.
        """
        if isinstance(node, list):
            return [self._expand(item, seen) for item in node]
        if not isinstance(node, dict):
            return node

        if "$ref" in node:
            ref = str(node["$ref"])
            if ref in seen:
                return {"$ref": ref, "x-circular": True}
            return self._expand(self._deref(ref), seen | {ref})

        expanded = {k: self._expand(v, seen) for k, v in node.items()}
        if "allOf" in expanded:
            expanded = _merge_all_of(expanded)
        return expanded

    # operation

    def _build_operations(self) -> list[Operation]:
        paths = self._doc.get("paths") or {}
        if not isinstance(paths, dict):
            raise SpecError("`paths` phải là một object")

        ops: list[Operation] = []
        for path, item in paths.items():
            if not isinstance(item, dict):
                continue
            chung = self._params(item.get("parameters", []))
            for method in HTTP_METHODS:
                raw = item.get(method)
                if not isinstance(raw, dict):
                    continue
                ops.append(self._one_operation(str(path), method, raw, chung))
        return ops

    def _one_operation(
        self,
        path: str,
        method: str,
        raw: dict[str, Any],
        params_muc_path: list[Param],
    ) -> Operation:
        declared = raw.get("operationId")
        params = _override(params_muc_path, self._params(raw.get("parameters", [])))
        return Operation(
            method=method,
            path=path,
            operation_id=str(declared) if declared else f"{method} {path}",
            has_declared_id=bool(declared),
            parameters=tuple(params),
            bodies=self._bodies(raw.get("requestBody")),
            responses=self._responses(raw.get("responses")),
            security=self._security(
                raw["security"] if "security" in raw else self._doc.get("security")
            ),
            summary=str(raw.get("summary", "")),
            deprecated=bool(raw.get("deprecated", False)),
            auth_khai=self._auth_khai(raw),
        )

    def _auth_khai(self, raw: dict[str, Any]) -> str:
        """Một trong ba khoá của `AUTH_KHAI`. Mức operation thắng mức toàn cục, như OpenAPI."""
        nguon = raw["security"] if "security" in raw else self._doc.get("security")
        if any(r.schemes for r in self._security(nguon)):
            return "co_yeu_cau"
        if "security" in raw or "security" in self._doc:
            return "tuong_minh_rong"
        return "khong_khai"

    def _params(self, raw: Any) -> list[Param]:
        if not isinstance(raw, list):
            return []
        out: list[Param] = []
        for item in raw:
            node = self._expand(item)
            if not isinstance(node, dict) or "name" not in node or "in" not in node:
                continue
            schema = node.get("schema")
            if not isinstance(schema, dict):
                # Tham số khai bằng `content` thay vì `schema` là hợp lệ trong OpenAPI 3.
                # Không lần vào đó thì tham số thành không có kiểu, im lặng, và ô độ phủ
                # của nó không bao giờ đánh dấu được bằng một request hợp lệ.
                schema = _schema_from_content(node.get("content"))
            out.append(
                Param(
                    name=str(node["name"]),
                    location=str(node["in"]),
                    # OpenAPI bắt tham số path luôn required, kể cả khi đặc tả quên khai
                    required=bool(node.get("required", node["in"] == "path")),
                    schema=dict(schema),
                    example=node.get("example"),
                )
            )
        return out

    def _bodies(self, raw: Any) -> tuple[Body, ...]:
        """Giữ **mọi** content type, không chỉ JSON.

        Đổi content type là một phép thử thật: bản XML của cùng một schema có thể nhận thêm
        property mà bản JSON không có, đó là đường vào mass assignment. Chỉ giữ một thì
        inventory che mất chỗ đáng đổi và độ phủ không có ô để đếm.
        """
        node = self._expand(raw) if raw else None
        if not isinstance(node, dict):
            return ()
        content = node.get("content")
        if not isinstance(content, dict) or not content:
            return ()
        required = bool(node.get("required", False))
        ra: list[Body] = []
        for content_type, media in content.items():
            if not isinstance(media, dict):
                continue
            schema = media.get("schema")
            ra.append(
                Body(
                    content_type=str(content_type),
                    required=required,
                    schema=dict(schema) if isinstance(schema, dict) else {},
                    example=_vi_du_media(media),
                )
            )
        # JSON lên đầu để `request_body` và phần lớn chỗ dùng lấy đúng cái hay dùng nhất.
        ra.sort(key=lambda b: (b.content_type != "application/json", b.content_type))
        return tuple(ra)

    def _responses(self, raw: Any) -> tuple[ResponseSpec, ...]:
        node = self._expand(raw) if raw else None
        if not isinstance(node, dict):
            return ()
        ra: list[ResponseSpec] = []
        for status, body in node.items():
            if not isinstance(body, dict):
                continue
            content = body.get("content")
            if not isinstance(content, dict):
                continue
            for content_type, media in content.items():
                if not isinstance(media, dict):
                    continue
                schema = media.get("schema")
                if isinstance(schema, dict):
                    ra.append(
                        ResponseSpec(
                            status=str(status),
                            content_type=str(content_type),
                            schema=dict(schema),
                            example=_vi_du_media(media),
                        )
                    )
        return tuple(ra)

    def _security(self, raw: Any) -> tuple[SecurityRequirement, ...]:
        if not isinstance(raw, list):
            return ()
        ra: list[SecurityRequirement] = []
        for yeu_cau in raw:
            if not isinstance(yeu_cau, dict):
                continue
            schemes = tuple(
                (str(name), tuple(str(s) for s in (scopes or []) if isinstance(scopes, list)))
                for name, scopes in yeu_cau.items()
            )
            ra.append(SecurityRequirement(schemes=schemes))
        return tuple(ra)


# hàm phụ


def _clean_path(path: str) -> str:
    return path.split("?")[0].split("#")[0].rstrip("/") or "/"


def _segments(path: str) -> list[str]:
    return [s for s in path.split("/") if s]


def _is_template(segment: str) -> bool:
    return "{" in segment and "}" in segment


def _servers(raw: Any) -> tuple[str, ...]:
    """Chuẩn hoá `servers`: chỉ giữ URL http(s) tuyệt đối, thay biến, cắt `/` cuối, khử trùng.

    Biến trong `servers` phải thay bằng `variables[name].default`, nếu không thì
    `proxy/policy.py` bỏ URL đó và allowlist thành rỗng, tức proxy chặn sạch mọi request
    và run tiêu hết ngân sách mà không gửi được gì. Cách thay lấy từ
    `vendor/strix/strix/utils/api_spec.py:112-123`.
    """
    if not isinstance(raw, list):
        return ()
    ra: list[str] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url", "")).strip()
        if not url:
            continue
        url = _substitute(url, entry.get("variables"))
        if "{" in url:
            continue
        parts = urlsplit(url)
        if parts.scheme.lower() not in DEFAULT_PORTS or not parts.hostname:
            continue
        ra.append(url.rstrip("/") or url)
    return tuple(dict.fromkeys(ra))


def _substitute(url: str, variables: Any) -> str:
    if not isinstance(variables, dict):
        return url
    for name, spec in variables.items():
        if isinstance(spec, dict) and "default" in spec:
            url = url.replace(f"{{{name}}}", str(spec["default"]))
    return url


def _base_paths(servers: tuple[str, ...]) -> tuple[str, ...]:
    """Phần đường dẫn của mỗi server URL, dài nhất trước, để cắt khỏi request path."""
    ra = {_clean_path(urlsplit(s).path) for s in servers}
    return tuple(sorted((p for p in ra if p != "/"), key=len, reverse=True))


def _schema_from_content(content: Any) -> dict[str, Any]:
    if not isinstance(content, dict):
        return {}
    for media in content.values():
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            return dict(media["schema"])
    return {}


def _field_names(schema: Any, depth: int = 0) -> set[str]:
    """Tên trường ở mọi độ sâu của một schema đã phẳng.

    Schema không có `properties` lẫn `items` mà có `example` thì đọc tên từ `example`. Thêm
    02/12/2026: đặc tả của DVAPI (mục 425 `DECISIONS.md`), sinh từ một bộ sưu tập Postman, khai mọi
    thân JSON là `type: object` kèm `example`, không có `properties`. Không đọc `example` thì bề
    mặt tham số của mọi operation rỗng, và `submit_finding` từ chối mọi tên trường thân request làm
    `parameter`, dù đặc tả có ghi tên đó. Suy ra từ chính đặc tả, không từ đáp án.
    """
    if depth > 12 or not isinstance(schema, dict):
        return set()
    ra: set[str] = set()
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, child in props.items():
            ra.add(str(name))
            ra |= _field_names(child, depth + 1)
    items = schema.get("items")
    if isinstance(items, dict):
        ra |= _field_names(items, depth + 1)
    if not ra and not isinstance(props, dict) and not isinstance(items, dict):
        ra |= _ten_tu_vi_du(schema.get("example"), depth + 1)
    return ra


def _vi_du_media(media: dict[str, Any]) -> Any:
    """`example` của một media type, hoặc `value` của phần tử đầu trong `examples`."""
    if media.get("example") is not None:
        return media["example"]
    nhieu = media.get("examples")
    if isinstance(nhieu, dict):
        for v in nhieu.values():
            if isinstance(v, dict) and "value" in v:
                return v["value"]
    return None


def _ten_tu_vi_du(vi_du: Any, depth: int = 0) -> set[str]:
    """Tên khoá ở mọi độ sâu của một giá trị ví dụ JSON. Phần tử của mảng gộp lại."""
    if depth > 12:
        return set()
    if isinstance(vi_du, dict):
        ra = {str(k) for k in vi_du}
        for v in vi_du.values():
            ra |= _ten_tu_vi_du(v, depth + 1)
        return ra
    if isinstance(vi_du, list):
        ra = set()
        for v in vi_du:
            ra |= _ten_tu_vi_du(v, depth + 1)
        return ra
    return set()


def _index_by_key(operations: tuple[Operation, ...]) -> dict[str, Operation]:
    """Dựng chỉ mục theo khoá, và từ chối `operationId` trùng nhau.

    Trùng thì cái sau đè cái trước và một operation biến mất khỏi mọi thứ tra theo khoá:
    ma trận độ phủ thiếu một ô, và hai lỗ hổng khác nhau bị join vào cùng một dòng ground
    truth. Đặc tả có `operationId` trùng là đặc tả sai, nên hỏng sớm còn hơn đếm sai.
    """
    index: dict[str, Operation] = {}
    for op in operations:
        cu = index.get(op.key)
        if cu is not None:
            raise SpecError(
                f"operationId {op.key!r} bị khai hai lần: "
                f"{cu.method.upper()} {cu.path} và {op.method.upper()} {op.path}. "
                f"Khoá operation phải là duy nhất thì mới đếm độ phủ và đối chiếu đáp án được"
            )
        index[op.key] = op
    return index


def _path_regex(template: str) -> str:
    """Đổi `/users/v1/{username}` thành biểu thức khớp `/users/v1/alice`."""
    parts = []
    for chunk in re.split(r"(\{[^/{}]*\})", _clean_path(template)):
        parts.append("[^/]+" if chunk.startswith("{") and chunk.endswith("}") else re.escape(chunk))
    return "".join(parts)


def _override(goc: list[Param], de: list[Param]) -> list[Param]:
    """Tham số khai ở operation thắng tham số cùng tên cùng vị trí khai ở mức path."""
    hop: dict[tuple[str, str], Param] = {p.ident: p for p in goc}
    for p in de:
        hop[p.ident] = p
    return list(hop.values())


def _merge_all_of(schema: dict[str, Any]) -> dict[str, Any]:
    """Làm phẳng `allOf` thành một schema.

    Gộp nông và đủ dùng cho việc dựng request: `properties` gộp lại, `required` hợp lại,
    các khoá khác thì nhánh sau ghi đè nhánh trước. Không xử lý `oneOf` và `anyOf`, vì
    chúng không có một dạng phẳng đúng và người gọi cần thấy nguyên bản.
    """
    ra: dict[str, Any] = {k: v for k, v in schema.items() if k != "allOf"}
    properties: dict[str, Any] = dict(ra.get("properties") or {})
    required: list[str] = list(ra.get("required") or [])

    nhanh = schema.get("allOf")
    for nhanh_con in nhanh if isinstance(nhanh, list) else []:
        if not isinstance(nhanh_con, dict):
            continue
        con = _merge_all_of(nhanh_con) if "allOf" in nhanh_con else nhanh_con
        for k, v in con.items():
            if k == "properties" and isinstance(v, dict):
                properties.update(v)
            elif k == "required" and isinstance(v, list):
                required.extend(str(x) for x in v)
            else:
                ra[k] = v

    if properties:
        ra["properties"] = properties
    if required:
        ra["required"] = sorted(dict.fromkeys(required))
    return ra
