// 账号和会话操作的路径、方法、标识、范围及权限。
type Operation = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

const ACCOUNT_EMAIL_GET: Operation = ("/account/email", "get", "getAccountEmail", "session", "");
const ACCOUNT_EMAIL_REQUEST: Operation = (
    "/account/email/requests",
    "post",
    "requestAccountEmail",
    "session",
    "",
);
const ACCOUNT_EMAIL_RESEND: Operation = (
    "/account/email/requests/{id}/resend",
    "post",
    "resendAccountEmail",
    "session",
    "",
);
const ACCOUNT_EMAIL_CANCEL: Operation = (
    "/account/email/requests/{id}",
    "delete",
    "cancelAccountEmail",
    "session",
    "",
);

const TOTP_ENROLL: Operation = (
    "/account/totp/enroll",
    "post",
    "enrollAccountTotp",
    "session",
    "",
);
const TOTP_VERIFY: Operation = (
    "/account/totp/verify",
    "post",
    "verifyAccountTotp",
    "session",
    "",
);
const TOTP_DISABLE: Operation = (
    "/account/totp/disable",
    "post",
    "disableAccountTotp",
    "session",
    "",
);
const TOTP_RECOVERY_GET: Operation = (
    "/account/totp/recovery-codes",
    "get",
    "getAccountTotpRecoveryCodes",
    "session",
    "",
);
const TOTP_NOTIFICATIONS: Operation = (
    "/account/totp/notifications",
    "get",
    "getAccountTotpNotifications",
    "session",
    "",
);
const TOTP_RECOVERY_POST: Operation = (
    "/account/totp/recovery-codes",
    "post",
    "regenerateAccountTotpRecoveryCodes",
    "session",
    "",
);
const TOTP_REBIND: Operation = (
    "/account/totp/rebind",
    "post",
    "startAccountTotpRebind",
    "preauth",
    "",
);
const TOTP_REBIND_CONFIRM: Operation = (
    "/account/totp/rebind/confirm",
    "post",
    "confirmAccountTotpRebind",
    "preauth",
    "",
);
const SESSION_ACTIVITY: Operation = (
    "/session/activity",
    "post",
    "recordSessionActivity",
    "session",
    "",
);
const SESSION_POLICY_GET: Operation = (
    "/platform/session-policy",
    "get",
    "getPlatformSessionPolicy",
    "platform",
    "platform.parameters.read",
);
const SESSION_POLICY_REPLACE: Operation = (
    "/platform/session-policy",
    "put",
    "replacePlatformSessionPolicy",
    "platform",
    "platform.parameters.write",
);
const WORKSPACE_TABS_GET: Operation = (
    "/account/workspace-tabs",
    "get",
    "getMyWorkspaceTabs",
    "session",
    "",
);
const WORKSPACE_TABS_REPLACE: Operation = (
    "/account/workspace-tabs",
    "put",
    "replaceMyWorkspaceTabs",
    "session",
    "",
);
