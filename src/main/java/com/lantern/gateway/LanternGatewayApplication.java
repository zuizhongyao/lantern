package com.lantern.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * 提灯 · Agent 微服务网关。
 *
 * 设计纪律（与 Python 版一致）：
 *  - 约束写在架构里，不写在提示词里；
 *  - 安全通道在模型之前，硬拒不派发 Agent；
 *  - 权限来自路由契约与 Agent Card，不是 prompt；
 *  - 决策即证据：每次运行第一条 trace 是路由决策，每次工具调用恰好一条；
 *  - 任何依赖不可达 fail-closed，不静默放行。
 */
@SpringBootApplication
public class LanternGatewayApplication {
    public static void main(String[] args) {
        SpringApplication.run(LanternGatewayApplication.class, args);
    }
}
