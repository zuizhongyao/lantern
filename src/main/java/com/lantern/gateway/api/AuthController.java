package com.lantern.gateway.api;

import cn.dev33.satoken.reactor.context.SaReactorHolder;
import cn.dev33.satoken.stp.StpUtil;
import cn.dev33.satoken.util.SaResult;
import com.lantern.gateway.config.SaTokenConfigure;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;

/**
 * 登录端点（鉴权层，独立于治理链）。
 *
 * 演示账号来自配置，零外部依赖可复跑；真实部署应替换为对接身份源。
 * 登录只发放 Token 与角色，不参与意图路由与工具白名单。
 */
@RestController
public class AuthController {

    /** 演示账号表：username -> (password, role)。供 StpInterface 与登录端点共用。 */
    public static final Map<String, String[]> ACCOUNTS = Map.of(
            "operator", new String[]{"op@123", "operator"},
            "approver", new String[]{"ap@123", "approver"},
            "auditor",   new String[]{"au@123", "auditor"},
            "admin",     new String[]{"ad@123", "admin"}
    );

    public record LoginRequest(String username, String password) {}

    @PostMapping("/auth/login")
    public Mono<SaResult> login(@RequestBody LoginRequest req) {
        String[] account = req == null ? null : ACCOUNTS.get(req.username());
        if (account == null || !account[0].equals(req.password())) {
            return Mono.just(SaResult.error("invalid credentials").setCode(401));
        }
        // WebFlux 下 Sa-Token 上下文走 Reactor Context，必须用 sync 包装才能拿到 Exchange。
        return SaReactorHolder.sync(() -> {
            StpUtil.login(req.username());
            return SaResult.ok("login ok").setData(Map.of(
                    "token", StpUtil.getTokenValue(),
                    "username", req.username(),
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
}
