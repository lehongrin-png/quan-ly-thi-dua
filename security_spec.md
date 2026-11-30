# Đặc tả Bảo mật Firestore (Security Spec - THPT Ea Súp Quản Lý Thi Đua)

## 1. Các bất biến dữ liệu (Data Invariants)
1. **Bảo vệ PII tài khoản (`/users/{userId}`)**: Chỉ chính chủ tài khoản hoặc Admin mới đọc được hồ sơ chứa `email`; người dùng không thể tự nâng `role` hoặc `assignedClassId` khi tạo hoặc cập nhật hồ sơ của chính mình.
2. **Cách ly dữ liệu theo lớp của GVCN**: Người dùng vai trò `gvcn` chỉ được đọc `dailyLogs`, `weeklyStudy`, `weeklyMovements`, `feedbacks` của đúng lớp mình chủ nhiệm (`homeroomTeacherUid == request.auth.uid` hoặc `classId == myAssignedClassId`). Với `weeklySummaries`, GVCN chỉ đọc được lớp khác khi tham số `settings/global.showOtherClassesRankToGvcn == true`.
3. **Khóa tuần bất biến (Terminal State Locking)**: Khi tuần tương ứng (`/weeks/{weekId}.isLocked == true`), mọi thao tác ghi/sửa/xóa trên `dailyLogs`, `weeklyStudy`, `weeklyMovements`, `weeklySummaries` đều bị chặn bởi Firestore Rules. Chỉ `bi_thu`, `pho_bi_thu`, `admin` được khóa tuần; chỉ `admin` và `bi_thu` được mở khóa tuần (`pho_bi_thu` bị chặn mở khóa).
4. **Danh mục và cấu hình chỉ Admin sửa**: `schoolYears`, `weeks` (trừ khóa/mở khóa), `classes`, `violationTypes`, `movementItems`, `settings`, `holidays` chỉ cho phép `admin` thêm/sửa/xóa.
5. **Nhật ký thao tác bất biến (`auditLogs`)**: Không cho phép sửa hoặc xóa (`allow update, delete: if false;`), chỉ cho phép ghi mới kèm `actorUid == request.auth.uid` và `createdAt == request.time`.
6. **Xác thực email Admin khởi tạo**: Email quản trị khởi tạo (`lehongrin@gmail.com`) chỉ được công nhận khi `request.auth.token.email_verified == true`.

## 2. Bộ 12 Payload Tấn Công ("Dirty Dozen")
1. **Self-Role Escalation**: GVCN gửi `create /users/{uid}` hoặc `update /users/{uid}` với `role: "admin"`. -> `PERMISSION_DENIED`.
2. **Ghost Field Shadow Update**: Ban nề nếp gửi `update /dailyLogs/{id}` thêm trường lạ `isAdminBypass: true`. -> `PERMISSION_DENIED`.
3. **Spoofed Unverified Admin Email**: Token có `email: "lehongrin@gmail.com"` nhưng `email_verified: false`. -> `PERMISSION_DENIED`.
4. **Cross-Class PII & Student Read by GVCN**: GVCN lớp `10A1` gọi `get /dailyLogs/2026-09-10_10A2` hoặc `list` không lọc lớp của mình. -> `PERMISSION_DENIED`.
5. **Locked Week Tampering**: Ban nề nếp sửa `dailyLogs` hoặc `weeklyStudy` thuộc tuần có `isLocked == true`. -> `PERMISSION_DENIED`.
6. **Phó Bí Thư Unauthorized Unlock**: Phó bí thư gửi `update /weeks/{weekId}` đặt `isLocked: false`. -> `PERMISSION_DENIED`.
7. **GVCN Direct Score Mutation**: GVCN gửi `create/update /dailyLogs/{id}` hoặc `/weeklySummaries/{id}`. -> `PERMISSION_DENIED`.
8. **Oversized ID Poisoning**: Gửi document ID dài 1500 ký tự hoặc chứa `/` / `$` vào `/classes/{classId}`. -> `PERMISSION_DENIED`.
9. **Audit Log Tampering**: Bất kỳ người dùng nào (kể cả Admin) gửi `update` hoặc `delete` trên `/auditLogs/{logId}`. -> `PERMISSION_DENIED`.
10. **Forged Timestamp**: Client gửi `createdAt` hoặc `updatedAt` khác `request.time`. -> `PERMISSION_DENIED`.
11. **Missing Mandatory Evidence**: Gửi `weeklyMovements` cho hạng mục yêu cầu minh chứng nhưng không hợp lệ kiểu hoặc vượt quá kích thước cho phép. -> `PERMISSION_DENIED`.
12. **Blanket User PII Scraping**: Người dùng không phải Admin gọi `list /users` để đọc email toàn trường. -> `PERMISSION_DENIED`.
