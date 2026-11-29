package com.lantern.gateway.api;

import cn.dev33.satoken.reactor.context.SaReactorHolder;
import cn.dev33.satoken.stp.StpUtil;
import cn.dev33.satoken.util.SaResult;
import com.lantern.gateway.config.SaTokenConfigure;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 登录端点（鉴权层，独立于治理链）。
 *
 * 安全加固：
 *   - 口令以 BCrypt 哈希存储，源码不再出现明文口令（OWASP ASVS 2.4 凭证保护）；
 *   - 登录失败计数 + 临时锁定，缓解暴力破解；
 *   - /auth/logout 主动失效 Token，补齐会话生命周期。
 *
 * 演示账号仍可用原口令登录（op@123 等），对外行为不变，仅内部存储形态改变。
 */
@RestController
public class AuthController {

    /** 演示账号表：username -> (BCrypt 口令哈希, role)。供 StpInterface 与登录端点共用。 */
    public static final Map<String, String[]> ACCOUNTS = Map.of(
            "operator", new String[]{"$2a$10$xkPgs78WGnRxmU6n86ov2.9WmpnpK18jNsrwMxGUYZ/1rchiZ2Fzi", "operator"},
            "approver", new String[]{"$2a$10$cv6Kf6tJAAQxKEkcXU3ekeDZF0UoeqhDn/NlLvVO.X07rCsmjUbAm", "approver"},
            "auditor",  new String[]{"$2a$10$/2I9gE3x7gmstAEy1gsvw.18S5.TWiMwStL.KihnFQ.f63s7/A0sC", "auditor"},
            "admin",    new String[]{"$2a$10$1I5jbmK7BRoSF4NDVhD/M.tMMrWR/7firX53qLoyM/xqSdOo1d9xe", "admin"}
    );

    /** 登录失败计数器：username -> (失败次数, 锁定截止 Instant)。内存实现，演示零外部依赖。 */
    private static final Map<String, FailState> FAILURES = new ConcurrentHashMap<>();
    private static final int MAX_ATTEMPTS = 5;
    private static final long LOCK_SECONDS = 60;
    private static final String DUMMY_HASH =
            "$2a$10$xkPgs78WGnRxmU6n86ov2.9WmpnpK18jNsrwMxGUYZ/1rchiZ2Fzi";

    private record FailState(int attempts, Instant lockedUntil) {
        static FailState fresh() { return new FailState(0, null); }
        boolean isLocked() { return lockedUntil != null && Instant.now().isBefore(lockedUntil); }
    }

    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

    public record LoginRequest(String username, String password) {}

    @PostMapping("/auth/login")
    public Mono<SaResult> login(@RequestBody LoginRequest req) {
        String username = req == null ? null : req.username();
        String password = req == null ? null : req.password();

        // 用户名枚举防护：未知用户也走一次 BCrypt 校验，响应时间与已知用户对齐。
        String[] account = username == null ? null : ACCOUNTS.get(username);
        String hash = account == null ? DUMMY_HASH : account[0];
        boolean passwordOk = password != null && encoder.matches(password, hash);

        FailState state = username == null ? null : FAILURES.get(username);
        if (state != null && state.isLocked()) {
            return Mono.just(SaResult.error("account temporarily locked").setCode(423));
        }

        if (account == null || !passwordOk) {
            if (username != null) {
                FAILURES.merge(username, new FailState(1, null), (old, fresh) -> {
                    int n = old.attempts() + 1;
                    return new FailState(n,
                            n >= MAX_ATTEMPTS ? Instant.now().plusSeconds(LOCK_SECONDS) : null);
                });
            }
            return Mono.just(SaResult.error("invalid credentials").setCode(401));
        }

        // 登录成功清空失败计数。
        if (username != null) FAILURES.remove(username);

        // WebFlux 下 Sa-Token 上下文走 Reactor Context，必须用 sync 包装才能拿到 Exchange。
        return SaReactorHolder.sync(() -> {
            StpUtil.login(username);
            StpUtil.getSession().set("role", account[1]);
            return SaResult.ok("login ok").setData(Map.of(
                    "token", StpUtil.getTokenValue(),
                    "username", username,
                    "role", account[1],
                    "roles", SaTokenConfigure.ROLES));
        });
    }

    /** 当前登录态自测端点（需登录，用于核对 Token 是否有效）。 */
    @GetMapping("/auth/me")
    public Mono<SaResult> me() {
        return SaReactorHolder.sync(() -> SaResult.ok().setData(Map.of(
                "loginId", StpUtil.getLoginId(),
                "role", StpUtil.getSession().get("role"),
                "token", StpUtil.getTokenValue())));
    }

    /** 主动登出：失效当前 Token，补齐会话生命周期（OWASP ASVS 3.3）。 */
    @PostMapping("/auth/logout")
    public Mono<SaResult> logout() {
        return SaReactorHolder.sync(() -> {
            StpUtil.logout();
            return SaResult.ok("logout ok");
        });
    }

    /** 供测试重置失败计数，验证锁定行为（非 HTTP 端点，仅测试辅助）。 */
    public static void resetFailures(String username) { FAILURES.remove(username); }

    public static FailState failState(String username) { return FAILURES.get(username); }
}
