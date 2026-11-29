package com.lantern.gateway.config;

import cn.dev33.satoken.context.SaHolder;
import cn.dev33.satoken.exception.NotRoleException;
import cn.dev33.satoken.filter.SaFilterAuthStrategy;
import cn.dev33.satoken.reactor.filter.SaReactorFilter;
import cn.dev33.satoken.router.SaRouter;
import cn.dev33.satoken.stp.StpUtil;
import cn.dev33.satoken.util.SaResult;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.List;

/**
 * Sa-Token 全局鉴权（Reactor / WebFlux）。
 *
 * 设计纪律：鉴权只回答「谁在调、以什么角色」，不参与意图路由与工具白名单。
 * 工具权限仍由 RouteGate 的 Agent Card 决定，两者分层、互不替代。
 *
 * 角色映射：
 *   - operator：路由、澄清、策略查询（日常值班处置）
 *   - approver：HITL 审批（高权限写操作）
 *   - auditor：trace 回放与审计
 *   - admin：全部端点
 */
@Configuration
public class SaTokenConfigure {

    @Bean
    public SaReactorFilter saReactorFilter() {
        return new SaReactorFilter()
                .addInclude("/**")
                // 注意：/auth/login 不能 exclude —— SaReactorFilter 只为 include 的请求初始化上下文，
                // exclude 会导致 StpUtil.login() 抛 SaTokenContext 未初始化。改在 auth 策略内放行。
                .addExclude("/health", "/favicon.ico")
                .setAuth(auth())
                .setError(e -> {
                    // fail-closed：鉴权异常一律拒绝，不静默放行；返回真实 HTTP 403。
                    String msg = (e == null || e.getMessage() == null) ? "auth failed" : e.getMessage();
                    SaHolder.getResponse().setStatus(403);
                    return SaResult.error(msg).setCode(403);
                });
    }

    private SaFilterAuthStrategy auth() {
        return obj -> {
            // 1) 登录与安全通道自测端点放行（上下文仍由过滤器初始化）；其余端点必须登录。
            SaRouter.notMatch("/auth/login", "/safety:check").check(StpUtil::checkLogin);

            // 2) HITL 审批：必须 approver 或 admin。
            SaRouter.match("/hitl/**").check(() -> {
                if (!StpUtil.hasRole("approver") && !StpUtil.hasRole("admin")) {
                    throw new NotRoleException("approver/admin", "guest");
                }
            });

            // 3) 审计与事件流：必须 auditor 或 admin。
            SaRouter.match("/trace/**", "/runs/**").check(() -> {
                if (!StpUtil.hasRole("auditor") && !StpUtil.hasRole("admin")) {
                    throw new NotRoleException("auditor/admin", "guest");
                }
            });

            // 4) 策略查询 operator 可读；策略写接口（若后续开放）预留仅 admin。
            //    当前 /policies 与 /policies:evaluate 为只读评估，登录即可。
        };
    }

    /** 供业务层读取当前调用方身份，写入 trace。 */
    public static String currentActor() {
        try {
            return StpUtil.isLogin() ? String.valueOf(StpUtil.getLoginId()) : "anonymous";
        } catch (Exception e) {
            return "anonymous";
        }
    }

    /** 供审计判断当前调用方是否具备指定角色。 */
    public static boolean hasRole(String role) {
        try {
            return StpUtil.hasRole(role);
        } catch (Exception e) {
            return false;
        }
    }

    /** 演示用角色清单（登录端点返回，便于复跑脚本核对）。 */
    public static final List<String> ROLES = List.of("operator", "approver", "auditor", "admin");
}
