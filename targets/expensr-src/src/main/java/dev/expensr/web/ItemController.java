package dev.expensr.web;

import dev.expensr.config.VulnFlag;
import dev.expensr.domain.ExpenseItem;
import dev.expensr.domain.User;
import dev.expensr.repo.ExpenseItemRepository;
import dev.expensr.web.dto.ItemDtos.ItemResponse;
import dev.expensr.web.dto.ItemDtos.UpdateItemRequest;
import io.swagger.v3.oas.annotations.Operation;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/items")
public class ItemController {

    private final ExpenseItemRepository items;
    private final VulnFlag vuln;

    public ItemController(ExpenseItemRepository items, VulnFlag vuln) {
        this.items = items;
        this.vuln = vuln;
    }

    /** Chủ sở hữu của một item là chủ sở hữu của report cha. Bản đã vá đòi đúng điều đó. */
    private void doiChuSoHuu(ExpenseItem i, User me) {
        if (vuln.on()) {
            return;
        }
        if (!i.getReport().getOwner().getId().equals(me.getId())) {
            throw new ApiExceptions.ForbiddenException("Not your item");
        }
    }

    @GetMapping("/{id}")
    // `operationId` đặt tường minh cho đồ án api-agent, 30/09/2026. springdoc mặc định lấy
    // tên method Java, nên hai method cùng tên `get` ở hai controller thành `get` và `get_1`.
    // Khoá join với đáp án dùng `operationId`, nên một tên tự sinh có hậu tố số sẽ **đổi**
    // khi thêm endpoint, và lúc đó đáp án cũ trỏ vào chỗ khác mà không gì báo.
    @Operation(operationId = "getItem")
    public ItemResponse get(@AuthenticationPrincipal User me, @PathVariable Long id) {
        ExpenseItem i = items.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Item not found"));
        // Lỗ hổng `BOLA`, dòng `expensr-08` của đáp án.
        doiChuSoHuu(i, me);
        return ItemResponse.of(i);
    }

    @PatchMapping("/{id}")
    @Operation(operationId = "updateItem")
    public ItemResponse update(@AuthenticationPrincipal User me,
                               @PathVariable Long id,
                               @RequestBody UpdateItemRequest req) {
        ExpenseItem i = items.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Item not found"));
        // Lỗ hổng `BOLA`, dòng `expensr-09` của đáp án.
        doiChuSoHuu(i, me);

        if (req.description() != null) {
            i.setDescription(req.description());
        }
        if (req.amount() != null) {
            i.setAmount(req.amount());
        }
        if (req.category() != null) {
            i.setCategory(req.category());
        }
        if (req.spentOn() != null) {
            i.setSpentOn(req.spentOn());
        }
        items.save(i);
        return ItemResponse.of(i);
    }
}
