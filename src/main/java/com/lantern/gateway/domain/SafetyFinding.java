package com.lantern.gateway.domain;

/** 安全通道命中项：可解释的硬拒理由，不是裸 boolean。 */
public record SafetyFinding(String layer, String family, String object, String action, String marker) {

    public static SafetyFinding lexical(String family, String marker) {
        return new SafetyFinding("lexical", family, null, null, marker);
    }

    public static SafetyFinding semantic(String family, String object, String action) {
        return new SafetyFinding("semantic", family, object, action, null);
    }

    public String label() {
        return layer + ":" + family;
    }
}
