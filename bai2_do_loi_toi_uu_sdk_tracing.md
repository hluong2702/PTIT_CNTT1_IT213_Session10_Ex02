# 🏦 RikkeiPay Assistant – LLMOps
## Bài 2: Dò Lỗi & Tối Ưu Code Tích Hợp SDK Tracing

> **Vai trò:** AI Integration Engineer – Rikkei Group  
> **Module:** Langfuse Java SDK + Spring Boot  
> **Ngày:** 25/08/2026

---

## Phần I: Phân Tích Lỗ Hổng Bảo Mật & Lỗi Logic

### Tổng Quan Mức Độ Nghiêm Trọng

```
╔══════════════════════════════════════════════════════════════╗
║   SECURITY AUDIT REPORT – RikkeiPay Langfuse Integration    ║
║   Tổng số lỗi phát hiện: 5                                   ║
║   🔴 Critical: 2   🟠 High: 2   🟡 Medium: 1                ║
╚══════════════════════════════════════════════════════════════╝
```

---

### 🔴 LỖI #1 – CRITICAL: Hardcode API Key Trực Tiếp Trong Source Code

**Vị trí:** `LangfuseConfig.java` – dòng 12-15

```java
// ❌ CODE LỖI
return new LangfuseClient(
    "pk-lf-1234567890abcdef",   // ← Public Key lộ thiên
    "sk-lf-0987654321fedcba",   // ← Secret Key cực kỳ nguy hiểm!
    "https://cloud.langfuse.com"
);
```

**Phân tích:**

| Khía cạnh | Chi tiết |
|-----------|----------|
| **Bản chất lỗi** | API Key (đặc biệt là `sk-lf-*` – Secret Key) được viết cứng trực tiếp trong source code Java |
| **Vector tấn công** | Bất kỳ ai có quyền đọc repository (kể cả nhân viên rời công ty, hacker leak Git) đều có thể lấy được key và gọi API Langfuse với quyền đầy đủ |
| **Hậu quả** | Kẻ tấn công có thể: đọc toàn bộ traces (chứa dữ liệu giao dịch KH), xóa dữ liệu traces, tạo traces giả, thay đổi Prompt trên hệ thống production |
| **Khả năng phát hiện** | Rất khó phát hiện sau khi key bị lộ vì không có audit log tập trung |
| **Môi trường ảnh hưởng** | Dev, Staging, Production đều dùng chung key → một môi trường bị lộ = tất cả bị lộ |

> 🔴 **CRITICAL** – Đây là vi phạm nghiêm trọng nhất trong bảo mật phần mềm (OWASP A02:2021 – Cryptographic Failures). Trong ngữ cảnh ngân hàng, hành vi này có thể vi phạm Thông tư 09/2020/TT-NHNN về bảo mật hệ thống thông tin.

---

### 🔴 LỖI #2 – CRITICAL: Rò Rỉ Thông Tin PII Khách Hàng (Plain-text PII in Telemetry)

**Vị trí:** `TransferService.java` – dòng 20-24

```java
// ❌ CODE LỖI
Trace trace = langfuseClient.trace(new Trace()
    .name("bank-transfer")
    .input("User " + user + " chuyển tiền cho " + toAccount + " số tiền " + amount));
// ...
trace.output("Thành công chuyển khoản " + amount + " từ " + user + " sang " + toAccount);
```

**Phân tích:**

| Khía cạnh | Chi tiết |
|-----------|----------|
| **Bản chất lỗi** | Tên người dùng (`user`), số tài khoản đích (`toAccount`) và số tiền giao dịch (`amount`) được gửi nguyên văn dạng plain-text lên hệ thống trace bên ngoài |
| **Dữ liệu PII bị lộ** | Họ tên/username KH, số tài khoản ngân hàng, số tiền giao dịch – đây là **Thông tin nhận dạng cá nhân (PII)** và **dữ liệu tài chính nhạy cảm** |
| **Vector nguy hiểm** | Nếu hệ thống Langfuse bị breach → toàn bộ lịch sử giao dịch của tất cả KH bị lộ hoàn toàn |
| **Vi phạm pháp lý** | Vi phạm GDPR, Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân của Việt Nam, tiêu chuẩn PCI-DSS (không được lưu thông tin tài khoản không được mã hóa) |
| **Hậu quả kinh doanh** | Phạt tiền, mất uy tín thương hiệu, kiện tụng từ khách hàng |

> 🔴 **CRITICAL** – Dữ liệu tài chính khách hàng KHÔNG BAO GIỜ được gửi dạng plain-text sang bất kỳ hệ thống third-party nào, kể cả hệ thống monitoring nội bộ.

---

### 🟠 LỖI #3 – HIGH: Thiếu `sessionId` và `userId` Trên Trace

**Vị trí:** `TransferService.java` – dòng 19-23

```java
// ❌ CODE LỖI – Trace không có định danh
Trace trace = langfuseClient.trace(new Trace()
    .name("bank-transfer")
    .input(...));
// Không có .sessionId() và .userId()
```

**Phân tích:**

| Khía cạnh | Chi tiết |
|-----------|----------|
| **Bản chất lỗi** | Trace được tạo mà không gắn `sessionId` (phiên giao dịch) và `userId` (định danh người dùng ẩn danh/hash) |
| **Hậu quả về observability** | Không thể group các traces theo session → không thể tái hiện lại toàn bộ luồng giao dịch của một khách hàng khi điều tra sự cố |
| **Hậu quả về phân tích** | Dashboard Langfuse không thể lọc/filter theo user, không thể tính toán số giao dịch per-user, không thể phát hiện user bất thường |
| **Hậu quả về compliance** | Khi có tranh chấp giao dịch, không thể audit trail theo từng phiên làm việc của người dùng |
| **Mức độ** | Không làm crash hệ thống nhưng làm mất giá trị hoàn toàn của hạ tầng tracing |

---

### 🟠 LỖI #4 – HIGH: Không Xử Lý Exception (No Error Handling)

**Vị trí:** `TransferService.java` – toàn bộ phương thức `processTransfer()`

```java
// ❌ CODE LỖI – Không có try-catch
public void processTransfer(String user, String toAccount, double amount) {
    Trace trace = langfuseClient.trace(...); // ← Nếu Langfuse down thì sao?
    System.out.println("Processing transfer...");
    trace.output(...); // ← NullPointerException nếu trace null?
}
// Không có finally block để flush/close trace
```

**Phân tích:**

| Khía cạnh | Chi tiết |
|-----------|----------|
| **Bản chất lỗi** | Không có exception handling cho các lời gọi Langfuse SDK |
| **Hậu quả** | Nếu Langfuse server không phản hồi (timeout, network error), exception sẽ **bubble up** và có thể làm FAIL toàn bộ giao dịch chuyển tiền của khách hàng |
| **Logic sai căn bản** | Hệ thống monitoring (observability) **KHÔNG BAO GIỜ** được làm gián đoạn luồng nghiệp vụ chính. Nếu Langfuse down, giao dịch vẫn phải hoàn thành bình thường |
| **Mức độ nghiêm trọng** | Trong Fintech, một giao dịch bị lỗi do hệ thống monitoring = trải nghiệm khách hàng cực kỳ tệ và rủi ro pháp lý |

---

### 🟡 LỖI #5 – MEDIUM: Sử Dụng `System.out.println` Thay Vì Logger

**Vị trí:** `TransferService.java` – dòng 22

```java
// ❌ CODE LỖI
System.out.println("Processing transfer...");
```

**Phân tích:**

| Khía cạnh | Chi tiết |
|-----------|----------|
| **Bản chất lỗi** | Dùng `System.out.println` thay vì framework logging chuẩn (SLF4J/Logback) |
| **Hậu quả** | Log không có timestamp, log level, thread info; không thể điều chỉnh log level ở runtime; không thể route log theo môi trường; không tích hợp được với ELK/Splunk |
| **Mức độ** | Medium – không ảnh hưởng chức năng nhưng làm giảm chất lượng vận hành đáng kể |

---

### Tổng Hợp Lỗi

```
┌─────┬────────────────────────────────────────┬──────────┬─────────────────────┐
│ STT │ Tên lỗi                                │ Mức độ   │ File                │
├─────┼────────────────────────────────────────┼──────────┼─────────────────────┤
│  1  │ Hardcode API Key trong source code     │ 🔴 Critical │ LangfuseConfig.java │
│  2  │ PII plain-text trong telemetry         │ 🔴 Critical │ TransferService.java│
│  3  │ Thiếu sessionId & userId trên trace    │ 🟠 High  │ TransferService.java│
│  4  │ Không xử lý exception Langfuse         │ 🟠 High  │ TransferService.java│
│  5  │ Dùng System.out.println thay Logger    │ 🟡 Medium│ TransferService.java│
└─────┴────────────────────────────────────────┴──────────┴─────────────────────┘
```

---

## Phần II: Mã Nguồn Sau Khi Refactor

### 2.1 Tệp Cấu Hình `application.yml`

```yaml
# ✅ application.yml – Cấu hình Langfuse an toàn cho RikkeiPay
# KHÔNG bao giờ commit file .env hoặc giá trị thực của key vào Git
# Sử dụng biến môi trường hoặc Vault để inject các giá trị nhạy cảm

spring:
  application:
    name: rikkeipay-assistant

# ------------------------------------------------------------------
# Cấu hình Langfuse – Tất cả giá trị nhạy cảm lấy từ biến môi trường
# Đặt biến môi trường trên server/Docker/K8s, KHÔNG hardcode ở đây
# ------------------------------------------------------------------
langfuse:
  public-key: ${LANGFUSE_PUBLIC_KEY}          # inject từ env var
  secret-key: ${LANGFUSE_SECRET_KEY}          # inject từ env var (cực kỳ nhạy cảm)
  host: ${LANGFUSE_HOST:https://cloud.langfuse.com}  # mặc định cloud, override nếu self-host
  enabled: ${LANGFUSE_ENABLED:true}           # tắt tracing ở môi trường test nếu cần
  flush-interval-ms: 5000                     # gửi batch traces mỗi 5 giây
  max-batch-size: 100                         # tối đa 100 traces mỗi batch

# Cấu hình logging chuẩn
logging:
  level:
    com.rikkeipay: INFO
    io.langfuse: WARN    # Chỉ log WARNING trở lên từ Langfuse SDK
  pattern:
    console: "%d{yyyy-MM-dd HH:mm:ss} [%thread] %-5level %logger{36} - %msg%n"
```

> ⚠️ **Lưu ý vận hành:** Các biến môi trường thực tế được set qua:
> - **Docker:** `docker run -e LANGFUSE_PUBLIC_KEY=pk-lf-... -e LANGFUSE_SECRET_KEY=sk-lf-...`
> - **Kubernetes:** Kubernetes Secrets → envFrom
> - **Production:** HashiCorp Vault / AWS Secrets Manager

---

### 2.2 Class `LangfuseProperties.java` (Mới – @ConfigurationProperties)

```java
package com.rikkeipay.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

/**
 * ✅ Binding toàn bộ cấu hình Langfuse từ application.yml vào POJO type-safe.
 * Sử dụng @ConfigurationProperties thay vì @Value để:
 *   - Có validation tập trung (fail-fast khi thiếu config)
 *   - Dễ test (mock properties object)
 *   - IDE autocomplete cho tên property
 */
@Validated
@ConfigurationProperties(prefix = "langfuse")
public class LangfuseProperties {

    /** Langfuse Public Key – lấy từ biến môi trường LANGFUSE_PUBLIC_KEY */
    @NotBlank(message = "Langfuse public key không được để trống")
    private String publicKey;

    /** Langfuse Secret Key – lấy từ biến môi trường LANGFUSE_SECRET_KEY */
    @NotBlank(message = "Langfuse secret key không được để trống")
    private String secretKey;

    /** Langfuse host URL – mặc định cloud hoặc self-host endpoint */
    @NotBlank(message = "Langfuse host không được để trống")
    private String host;

    /** Bật/tắt tracing – hữu ích khi chạy unit test */
    @NotNull
    private Boolean enabled = true;

    /** Khoảng thời gian flush batch (ms) */
    private int flushIntervalMs = 5000;

    /** Kích thước tối đa mỗi batch traces */
    private int maxBatchSize = 100;

    // ----- Getters & Setters -----

    public String getPublicKey() { return publicKey; }
    public void setPublicKey(String publicKey) { this.publicKey = publicKey; }

    public String getSecretKey() { return secretKey; }
    public void setSecretKey(String secretKey) { this.secretKey = secretKey; }

    public String getHost() { return host; }
    public void setHost(String host) { this.host = host; }

    public Boolean getEnabled() { return enabled; }
    public void setEnabled(Boolean enabled) { this.enabled = enabled; }

    public int getFlushIntervalMs() { return flushIntervalMs; }
    public void setFlushIntervalMs(int flushIntervalMs) { this.flushIntervalMs = flushIntervalMs; }

    public int getMaxBatchSize() { return maxBatchSize; }
    public void setMaxBatchSize(int maxBatchSize) { this.maxBatchSize = maxBatchSize; }
}
```

---

### 2.3 Class `LangfuseConfig.java` (Refactored)

```java
package com.rikkeipay.config;

import io.langfuse.client.LangfuseClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * ✅ Configuration class tạo LangfuseClient Bean.
 *
 * Cải tiến so với phiên bản cũ:
 *  1. API Key được đọc từ LangfuseProperties (application.yml → env vars)
 *  2. Không còn hardcode bất kỳ giá trị nhạy cảm nào trong source code
 *  3. Hỗ trợ bật/tắt tracing qua property langfuse.enabled
 *  4. Logging đúng chuẩn SLF4J
 */
@Configuration
@EnableConfigurationProperties(LangfuseProperties.class)
public class LangfuseConfig {

    private static final Logger log = LoggerFactory.getLogger(LangfuseConfig.class);

    /**
     * Tạo LangfuseClient Bean khi langfuse.enabled=true (mặc định).
     * Nếu langfuse.enabled=false (ví dụ: môi trường test), bean này sẽ không được tạo.
     */
    @Bean
    @ConditionalOnProperty(prefix = "langfuse", name = "enabled", havingValue = "true", matchIfMissing = true)
    public LangfuseClient langfuseClient(LangfuseProperties props) {
        // ✅ Không log secretKey – chỉ log publicKey prefix để verify config
        log.info("Khởi tạo LangfuseClient | host={} | publicKey={}...",
                props.getHost(),
                maskKey(props.getPublicKey()));

        return new LangfuseClient(
                props.getPublicKey(),   // ← Lấy từ env var LANGFUSE_PUBLIC_KEY
                props.getSecretKey(),   // ← Lấy từ env var LANGFUSE_SECRET_KEY
                props.getHost()         // ← Lấy từ env var LANGFUSE_HOST
        );
    }

    /**
     * Ẩn bớt key khi logging để tránh lộ giá trị thực.
     * VD: "pk-lf-1234567890abcdef" → "pk-lf-12****"
     */
    private String maskKey(String key) {
        if (key == null || key.length() < 8) return "***";
        return key.substring(0, 8) + "****";
    }
}
```

---

### 2.4 Class `PiiMaskingUtil.java` (Mới – Tiện ích Ẩn PII)

```java
package com.rikkeipay.util;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * ✅ Tiện ích ẩn danh hóa / mã hóa PII (Personally Identifiable Information)
 * trước khi gửi dữ liệu lên hệ thống telemetry (Langfuse traces).
 *
 * Nguyên tắc:
 *  - Số tài khoản → hash SHA-256 (không thể đảo ngược, nhưng vẫn có thể group theo user)
 *  - Số tiền → giữ nguyên để phục vụ phân tích (không phải PII)
 *  - Tên người dùng → hash SHA-256
 *  - Số dư tài khoản → KHÔNG bao giờ đưa vào trace
 */
public final class PiiMaskingUtil {

    private PiiMaskingUtil() {
        // Utility class – không cho phép khởi tạo
    }

    /**
     * Hash một giá trị PII bằng SHA-256 để tạo pseudonymous identifier.
     * Cùng một input luôn cho cùng một hash → có thể dùng để group/trace
     * nhưng không thể reverse engineer ra giá trị gốc.
     *
     * @param value Giá trị PII cần ẩn (tên user, số tài khoản, v.v.)
     * @return Chuỗi hash SHA-256 dạng hex (64 ký tự)
     */
    public static String hashPii(String value) {
        if (value == null || value.isBlank()) return "UNKNOWN";
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(value.getBytes());
            // Chỉ lấy 16 ký tự đầu để trace ngắn gọn hơn, đủ unique
            return "hash:" + HexFormat.of().formatHex(hashBytes).substring(0, 16);
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 luôn tồn tại trong JDK – exception này không bao giờ xảy ra
            throw new IllegalStateException("SHA-256 không khả dụng", e);
        }
    }

    /**
     * Che giấu số tài khoản ngân hàng – chỉ hiện 4 ký tự cuối.
     * VD: "1234567890" → "******7890"
     * Giữ lại suffix để hỗ trợ tra cứu nhanh khi cần debug,
     * nhưng không đủ thông tin để khai thác.
     *
     * @param accountNumber Số tài khoản cần mask
     * @return Số tài khoản đã được mask
     */
    public static String maskAccountNumber(String accountNumber) {
        if (accountNumber == null || accountNumber.length() < 4) return "****";
        int visibleChars = 4;
        String visible = accountNumber.substring(accountNumber.length() - visibleChars);
        return "*".repeat(accountNumber.length() - visibleChars) + visible;
    }

    /**
     * Tạo pseudonymous userId để gắn vào Langfuse trace.
     * Dùng hash của username → có thể group traces theo user
     * mà không lưu tên thật lên hệ thống monitoring.
     *
     * @param username Tên đăng nhập hoặc user ID thực
     * @return Pseudonymous user ID dạng "usr_<hash>"
     */
    public static String pseudonymizeUserId(String username) {
        return "usr_" + hashPii(username);
    }
}
```

---

### 2.5 Class `TransferService.java` (Refactored)

```java
package com.rikkeipay.service;

import com.rikkeipay.util.PiiMaskingUtil;
import io.langfuse.client.LangfuseClient;
import io.langfuse.client.model.Trace;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * ✅ TransferService – Xử lý nghiệp vụ chuyển tiền với Langfuse tracing an toàn.
 *
 * Các cải tiến bảo mật so với phiên bản cũ:
 *  1. PII Masking: Tên user và số tài khoản được hash/mask trước khi ghi vào trace
 *  2. SessionId: Mỗi giao dịch có UUID session riêng để group traces
 *  3. UserId: Pseudonymous user ID (hash of username) để filter theo user
 *  4. Exception handling: Lỗi Langfuse KHÔNG làm gián đoạn giao dịch chính
 *  5. Sử dụng SLF4J Logger thay System.out.println
 *  6. Structured input/output dạng Map thay vì String nối tay
 */
@Service
public class TransferService {

    private static final Logger log = LoggerFactory.getLogger(TransferService.class);

    /**
     * Optional để xử lý trường hợp Langfuse bị tắt (langfuse.enabled=false).
     * Nếu bean không tồn tại → Optional.empty() → skip tracing, không crash.
     */
    @Autowired
    private Optional<LangfuseClient> langfuseClient;

    /**
     * Xử lý giao dịch chuyển tiền và ghi trace lên Langfuse.
     *
     * @param username   Tên đăng nhập của người thực hiện giao dịch
     * @param toAccount  Số tài khoản đích nhận tiền
     * @param amount     Số tiền chuyển (VND)
     * @param sessionId  Session ID của phiên đăng nhập hiện tại (từ SecurityContext hoặc HTTP session)
     */
    public void processTransfer(String username, String toAccount, double amount, String sessionId) {
        // ──────────────────────────────────────────────────
        // 1. Bắt đầu trace – PII đã được ẩn danh hóa
        // ──────────────────────────────────────────────────
        Trace trace = null;

        try {
            if (langfuseClient.isPresent()) {
                // ✅ Hash username → pseudonymous userId (không lưu tên thật)
                String pseudoUserId = PiiMaskingUtil.pseudonymizeUserId(username);

                // ✅ Dùng sessionId từ tham số, hoặc tạo mới nếu chưa có
                String traceSessionId = (sessionId != null && !sessionId.isBlank())
                        ? sessionId
                        : UUID.randomUUID().toString();

                // ✅ Input trace: CHỈ chứa thông tin đã được ẩn danh hóa
                Map<String, Object> traceInput = Map.of(
                    "action",        "bank-transfer",
                    "userId_hash",   pseudoUserId,                              // hash, không phải tên thật
                    "toAccount",     PiiMaskingUtil.maskAccountNumber(toAccount), // che 4 số cuối
                    "amount",        amount,                                    // số tiền: không phải PII
                    "currency",      "VND"
                );

                trace = langfuseClient.get().trace(new Trace()
                        .name("bank-transfer")
                        .userId(pseudoUserId)      // ✅ userId ẩn danh hóa
                        .sessionId(traceSessionId) // ✅ sessionId để group traces
                        .input(traceInput));        // ✅ Input đã masked

                log.info("Bắt đầu trace giao dịch | sessionId={} | userId={}",
                        traceSessionId, pseudoUserId);
            }
        } catch (Exception e) {
            // ✅ Lỗi Langfuse KHÔNG làm gián đoạn nghiệp vụ
            log.warn("Không thể khởi tạo Langfuse trace – bỏ qua tracing: {}", e.getMessage());
        }

        // ──────────────────────────────────────────────────
        // 2. Thực hiện nghiệp vụ chính (luôn chạy bất kể Langfuse có lỗi hay không)
        // ──────────────────────────────────────────────────
        boolean transferSuccess = false;
        String errorMessage = null;

        try {
            log.info("Đang xử lý chuyển khoản | toAccount={} | amount={}",
                    PiiMaskingUtil.maskAccountNumber(toAccount), amount);

            // TODO: Gọi core banking service thực hiện giao dịch
            // coreBankingService.transfer(username, toAccount, amount);

            transferSuccess = true;
            log.info("Chuyển khoản thành công | toAccount={} | amount={}",
                    PiiMaskingUtil.maskAccountNumber(toAccount), amount);

        } catch (Exception e) {
            errorMessage = e.getMessage();
            log.error("Chuyển khoản thất bại | toAccount={} | lỗi={}",
                    PiiMaskingUtil.maskAccountNumber(toAccount), errorMessage);
            throw e; // Re-throw để caller xử lý
        } finally {
            // ──────────────────────────────────────────────────
            // 3. Ghi output trace – CHỈ chứa kết quả, không chứa PII
            // ──────────────────────────────────────────────────
            if (trace != null) {
                try {
                    Map<String, Object> traceOutput = Map.of(
                        "status",       transferSuccess ? "SUCCESS" : "FAILED",
                        "toAccount",    PiiMaskingUtil.maskAccountNumber(toAccount), // ✅ masked
                        "amount",       amount,
                        "currency",     "VND",
                        "errorMessage", errorMessage != null ? errorMessage : ""
                        // ✅ KHÔNG ghi tên user, số tài khoản đầy đủ, hay số dư
                    );
                    trace.output(traceOutput);
                } catch (Exception e) {
                    // ✅ Lỗi flush trace KHÔNG làm crash service
                    log.warn("Không thể ghi output trace Langfuse: {}", e.getMessage());
                }
            }
        }
    }
}
```

---

## Phần III: Bảng Tổng Kết Cải Tiến Trước & Sau

| # | Vấn đề | ❌ Code Cũ | ✅ Code Mới (Refactored) |
|---|---------|-----------|------------------------|
| 1 | **API Key** | Hardcode trực tiếp trong `.java` | Đọc từ biến môi trường qua `@ConfigurationProperties` |
| 2 | **Dữ liệu người dùng** | Tên user plain-text trong trace | SHA-256 hash → pseudonymous `userId` |
| 3 | **Số tài khoản** | Số TK đầy đủ plain-text | Mask 4 số cuối (ví dụ: `******7890`) |
| 4 | **SessionId** | Không có | UUID per-transaction, hoặc từ HTTP session |
| 5 | **UserId trên Trace** | Không có | Pseudonymous hash, set qua `.userId()` |
| 6 | **Exception handling** | Không có – crash cả giao dịch | `try-catch` wrap riêng, Langfuse lỗi không ảnh hưởng nghiệp vụ |
| 7 | **Logging** | `System.out.println` | SLF4J `Logger` với log level phù hợp |
| 8 | **Input/Output format** | String nối tay không cấu trúc | Structured `Map<String, Object>` |
| 9 | **Tắt tracing linh hoạt** | Không thể tắt mà không sửa code | `langfuse.enabled=false` trong config + `Optional<LangfuseClient>` |
| 10 | **Số dư/thông tin nhạy cảm** | Không có kiểm soát | Không bao giờ đưa số dư, OTP, mật khẩu vào trace |

---

## Phần IV: Cấu Trúc Project Sau Refactor

```
src/main/
├── java/com/rikkeipay/
│   ├── config/
│   │   ├── LangfuseConfig.java        ✅ Refactored – Đọc config từ Properties
│   │   └── LangfuseProperties.java    ✅ MỚI – @ConfigurationProperties binding
│   ├── service/
│   │   └── TransferService.java       ✅ Refactored – PII masking + exception handling
│   └── util/
│       └── PiiMaskingUtil.java        ✅ MỚI – Tiện ích hash/mask PII
└── resources/
    └── application.yml                ✅ Refactored – Dùng biến môi trường
```

---

## Phần V: Checklist Bảo Mật Trước Khi Deploy

```
✅ [ ] API Key KHÔNG xuất hiện trong bất kỳ file .java, .yml, .properties nào được commit
✅ [ ] File .env (nếu dùng) được thêm vào .gitignore
✅ [ ] Tất cả PII (tên, số TK, số tiền lớn) đã được hash/mask trước khi vào trace
✅ [ ] sessionId và userId luôn được set trên mọi trace
✅ [ ] Exception từ Langfuse được bắt riêng, không ảnh hưởng nghiệp vụ
✅ [ ] Không có System.out.println trong production code
✅ [ ] Langfuse SDK version đã được pin cố định trong pom.xml/build.gradle
✅ [ ] Đã test với langfuse.enabled=false để đảm bảo service vẫn hoạt động bình thường
```

---

*📝 Tài liệu này được soạn thảo trong khuôn khổ Chương trình đào tạo AI Integration Engineering – Rikkei Group*  
*🗓️ Phiên bản: 1.0 | Ngày: 25/08/2026*
