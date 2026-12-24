import React, { useCallback, useEffect, useRef, useState } from 'react';

export type SetupModeModule = {
  key: string;
  state: string;
  enabled: boolean;
  message: string;
};

export type SetupModeDependency = {
  key: string;
  available: boolean;
  message: string;
};

export type SetupModeManifest = {
  mode: string;
  modules: SetupModeModule[];
  dependencies: SetupModeDependency[];
};

export type RuntimeModeState = {
  manifest: SetupModeManifest | null;
  loading: boolean;
  error: string;
  reload: () => void;
};

const MODE_REQUEST_ERROR = '读取运行模式失败。';

export function setupModeLabel(mode?: string): string {
  switch (mode) {
    case 'standalone-admin':
      return 'Standalone Admin';
    case 'standalone-iam':
      return 'Standalone IAM';
    case 'saas-platform':
      return 'SaaS Platform';
    case 'standalone-pki':
      return 'Standalone PKI';
    default:
      return '模式未声明';
  }
}

export function setupModeModuleLabel(key: string): string {
  const labels: Record<string, string> = {
    authentication: '认证与登录',
    authorization: '授权与权限',
    administration: '管理控制台',
    'account-center': '账户中心',
    applications: '应用与客户端',
    'private-ca': '私有 CA',
    'organization-management': '组织管理',
    resources: '资源管理',
    'customer-support': '客户支持',
    'tenant-self-service': '租户自助',
    scheduler: '持久任务',
    entitlements: '产品权益',
    quota: '用量配额'
  };
  return labels[key] ?? key;
}

export function setupModeDependencyLabel(key: string): string {
  const labels: Record<string, string> = {
    postgresql: 'PostgreSQL',
    'scheduler-catalog': '任务目录',
    'entitlement-engine': '权益引擎',
    'quota-store': '配额存储'
  };
  return labels[key] ?? key;
}

function modeErrorMessage(body: unknown, status: number): string {
  if (body && typeof body === 'object') {
    const candidate = body as { message?: unknown; error?: unknown };
    if (typeof candidate.message === 'string' && candidate.message.trim()) {
      return candidate.message;
    }
    if (typeof candidate.error === 'string' && candidate.error.trim()) {
      return candidate.error;
    }
  }
  return `HTTP ${status}`;
}

async function readModeManifest(): Promise<SetupModeManifest> {
  const response = await fetch('/v1/platform/mode');
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(modeErrorMessage(body, response.status));
  }
  if (
    !body ||
    typeof body !== 'object' ||
    typeof (body as SetupModeManifest).mode !== 'string' ||
    !Array.isArray((body as SetupModeManifest).modules) ||
    !Array.isArray((body as SetupModeManifest).dependencies)
  ) {
    throw new Error('运行模式响应格式无效。');
  }
  return body as SetupModeManifest;
}

export function useRuntimeModeManifest(): RuntimeModeState {
  const [manifest, setManifest] = useState<SetupModeManifest | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const initialLoadStarted = useRef(false);

  const reload = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      setManifest(await readModeManifest());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : MODE_REQUEST_ERROR);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (initialLoadStarted.current) {
      return;
    }
    initialLoadStarted.current = true;
    void reload();
  }, [reload]);

  return { manifest, loading, error, reload: () => void reload() };
}

function modeModuleStatus(module: SetupModeModule): string {
  return module.enabled ? '已启用' : '不可用';
}

// These modes retain authorized compatibility routes for these modules.
function hasCompatibilityRoutes(mode: string, key: string): boolean {
  return (mode === 'standalone-admin' || mode === 'standalone-iam')
    && ['tenant-self-service', 'scheduler', 'entitlements', 'quota'].includes(key);
}

export function setupModeModuleMessage(mode: string, module: SetupModeModule): string {
  if (module.enabled || !hasCompatibilityRoutes(mode, module.key)) return module.message;
  const guidance = '此模式未将该功能列为标准模块。兼容 API 仍按身份和权限处理请求。';
  return module.key === 'tenant-self-service'
    ? `${guidance} 租户自助请求需有效组织范围和成员身份，修改还需委派管理权限及适用的 MFA 验证。`
    : guidance;
}

function hasCompatibilityDependency(mode: string, key: string): boolean {
  return (mode === 'standalone-admin' || mode === 'standalone-iam')
    && ['scheduler-catalog', 'entitlement-engine', 'quota-store'].includes(key);
}

export function setupModeDependencyMessage(mode: string, dependency: SetupModeDependency): string {
  return !dependency.available && hasCompatibilityDependency(mode, dependency.key)
    ? '此模式未将其列为标准模块依赖。相关兼容 API 仍按身份和权限处理请求。'
    : dependency.message;
}

export function RuntimeModePanel({ state }: { state: RuntimeModeState }) {
  const { manifest, loading, error, reload } = state;
  const modeName = setupModeLabel(manifest?.mode);

  return (
    <section
      className="panel runtime-mode-panel"
      aria-labelledby="runtime-mode-heading"
      aria-busy={loading}
    >
      <div className="panel-title">
        <h2 id="runtime-mode-heading">运行模式</h2>
        {manifest ? (
          <span className="badge" aria-label="当前运行模式">
            {modeName}
          </span>
        ) : null}
      </div>

      {loading && !manifest ? (
        <p className="runtime-mode-status" aria-live="polite">
          正在读取运行模式...
        </p>
      ) : null}

      {error ? (
        <div className="runtime-mode-error">
          <p className="runtime-mode-status" aria-live="polite">
            运行模式读取失败：{error}
          </p>
          <button
            type="button"
            className="secondary"
            aria-label="重试运行模式"
            onClick={reload}
            disabled={loading}
          >
            重试
          </button>
        </div>
      ) : null}

      {manifest ? (
        <>
          <p className="runtime-mode-summary">
            当前运行模式：<strong>{modeName}</strong>
          </p>
          <div className="runtime-mode-group">
            <h3>模块状态</h3>
            <ul className="runtime-mode-list">
              {manifest.modules.map((module) => {
                const label = setupModeModuleLabel(module.key);
                const compatibility = !module.enabled && hasCompatibilityRoutes(manifest.mode, module.key);
                return (
                  <li key={module.key} className={module.enabled ? '' : 'runtime-mode-unavailable'}>
                    <div>
                      <strong>{label}</strong>
                      <span>{setupModeModuleMessage(manifest.mode, module)}</span>
                    </div>
                    {module.enabled ? (
                      <span
                        className="badge setup-mode-enabled"
                        aria-label={`${label}状态`}
                      >
                        {modeModuleStatus(module)}
                      </span>
                    ) : (
                      <button
                        type="button"
                        className="secondary runtime-mode-disabled-entry"
                        disabled
                        title={compatibility ? '兼容 API 仍按身份和权限处理请求。' : module.message}
                        aria-label={`${label}模块不可用`}
                      >
                        {label}（不可用）
                      </button>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
          <div className="runtime-mode-group">
            <h3>依赖状态</h3>
            <ul className="runtime-mode-list runtime-mode-dependencies">
              {manifest.dependencies.map((dependency) => {
                const label = setupModeDependencyLabel(dependency.key);
                return (
                  <li key={dependency.key} className={dependency.available ? '' : 'runtime-mode-unavailable'}>
                    <div>
                      <strong>{label}</strong>
                      <span>{setupModeDependencyMessage(manifest.mode, dependency)}</span>
                    </div>
                    <span
                      className={`badge ${dependency.available ? 'setup-mode-enabled' : 'setup-mode-unavailable'}`}
                      aria-label={`${label}状态`}
                    >
                      {dependency.available ? '可用' : '不可用'}
                    </span>
                  </li>
                );
              })}
            </ul>
          </div>
        </>
      ) : null}
    </section>
  );
}
