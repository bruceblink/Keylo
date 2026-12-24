import { useState } from 'react';
import { HumanAdminSession } from './human-admin-session';
import { RuntimeModePanel, type RuntimeModeState } from './mode-manifest';
import { PrivateCaWorkflow } from './private-ca-workflow';
import { PrivateCaRenewalAlerts } from './private-ca-renewal-alerts';

type PrivateCaIdentity = {
  sub?: string;
  uid?: string;
  principal_type?: string;
};

export function PrivateCaConsole({ modeState }: { modeState: RuntimeModeState }) {
  const [token, setToken] = useState('');
  const [identity, setIdentity] = useState<PrivateCaIdentity | null>(null);
  const [sessionNotice, setSessionNotice] = useState('');

  function acceptHumanSession(nextToken: string, nextIdentity?: PrivateCaIdentity) {
    setToken(nextToken);
    setIdentity(nextIdentity ?? null);
    setSessionNotice('近期 TOTP 已验证。服务器会在每个 Private CA 请求中核验账号当前权限。');
  }

  function logout() {
    setToken('');
    setIdentity(null);
    setSessionNotice('已退出 PKI 控制台。');
  }

  return (
    <main className="page private-ca-page">
      <header className="header">
        <div>
          <p className="eyebrow">KEYLO PRIVATE CA</p>
          <h1>私有 CA 控制台</h1>
          <p>创建并管理信任域、证书配置和签发记录。</p>
        </div>
        {token ? (
          <button type="button" className="secondary" onClick={logout}>退出</button>
        ) : null}
      </header>

      {token ? (
        <>
          <section className="panel private-ca-session" aria-label="当前登录身份">
            <div>
              <strong>具名用户</strong>
              <span>{identity?.sub ?? identity?.uid ?? '已登录'}</span>
            </div>
            <p>{sessionNotice}</p>
          </section>
          <p className="private-ca-scope-note">
            信任域、证书配置和签发方通过 ID 读取。创建后会自动填入 ID，也可以输入已有 ID。
            证书签发由外部流程完成。本页管理和读取证书元数据与撤销状态，不生成证书或私钥。
          </p>
          <PrivateCaWorkflow token={token} onSessionExpired={logout} />
          <PrivateCaRenewalAlerts token={token} onSessionExpired={logout} />
          <RuntimeModePanel state={modeState} />
        </>
      ) : (
        <>
          <HumanAdminSession mode="private-ca" onAuthorized={acceptHumanSession} />
          <RuntimeModePanel state={modeState} />
        </>
      )}
    </main>
  );
}
