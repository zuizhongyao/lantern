package com.lantern.gateway.config;

import cn.dev33.satoken.stp.StpInterface;
import com.lantern.gateway.api.AuthController;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * Sa-Token 权限数据源：按 loginId 返回角色与权限。
 * 演示账号来自内存表，零外部依赖；真实部署替换为对接用户中心/DB。
 */
@Component
public class StpInterfaceImpl implements StpInterface {

    @Override
    public List<String> getPermissionList(Object loginId, String loginType) {
        // 权限即角色名（演示口径）；真实系统应返回细粒度权限码。
        return getRoleList(loginId, loginType);
    }

    @Override
    public List<String> getRoleList(Object loginId, String loginType) {
        String[] account = AuthController.ACCOUNTS.get(String.valueOf(loginId));
        if (account == null) {
            return List.of();
        }
        return List.of(account[1]);
    }
}
