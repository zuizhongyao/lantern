package com.lantern.gateway.policy;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * 依赖健康探测器：策略门禁的输入来源之一。
 *
 * 设计纪律（fail-closed）：任何依赖不可达必须返回 false，
 * 由 PolicyService 的 else-chain 裁决为 fail_closed，绝不静默放行。
 * 探针用 SELECT 1 做最小往返，异常一律吞掉并降级为不可用。
 */
@Component
public class DependencyHealth {

    private final JdbcTemplate jdbc;

    public DependencyHealth(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** 核心留痕库是否可达。不可达时治理链必须 fail-closed。 */
    public boolean coreStoreAvailable() {
        try {
            Integer one = jdbc.queryForObject("SELECT 1", Integer.class);
            return one != null && one == 1;
        } catch (Exception e) {
            return false;
        }
    }
}
