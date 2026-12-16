import React from 'react';
import { useLocalize, useMCPServerManager } from '~/hooks';

const providers = [
  ['workspace-mcp', 'com_ui_google_connections_workspace'],
  ['workspace-mcp-appscript', 'com_ui_google_connections_script'],
] as const;

export default function Connections() {
  const localize = useLocalize();
  const {
    isLoading,
    getOAuthUrl,
    isInitializing,
    cancelOAuthFlow,
    connectionStatus,
    initializeServer,
    availableMCPServers,
  } = useMCPServerManager({ selectOnConnect: false });

  const visible = providers.filter(([name]) =>
    availableMCPServers.some(
      (server) => server.serverName === name && !server.dbId && !server.consumeOnly,
    ),
  );
  const pending = visible.some(
    ([name]) =>
      isInitializing(name) ||
      getOAuthUrl(name) ||
      connectionStatus?.[name]?.connectionState === 'connecting',
  );

  return (
    <section className="mx-auto w-full max-w-xl overflow-y-auto px-6 py-12 text-text-primary">
      <h1 className="text-2xl font-semibold">{localize('com_ui_google_connections')}</h1>
      <p className="my-4 text-sm text-text-secondary">
        {localize('com_ui_google_connections_intro')}
      </p>
      {isLoading && <p role="status">{localize('com_ui_loading')}</p>}
      {!isLoading && !visible.length && (
        <p role="status">{localize('com_ui_google_connections_unavailable')}</p>
      )}
      <ul className="mb-6 divide-y divide-border-light">
        {visible.map(([name, label]) => {
          const state = connectionStatus?.[name]?.connectionState;
          const url = getOAuthUrl(name);
          const connected = state === 'connected';
          const waiting =
            !connected && (isInitializing(name) || state === 'connecting' || Boolean(url));
          return (
            <li key={name} className="flex flex-wrap items-center justify-between gap-3 py-5">
              <h2 className="font-medium">{localize(label)}</h2>
              {connected && (
                <span role="status">{localize('com_ui_google_connections_ready')}</span>
              )}
              {waiting && (
                <div className="flex gap-3">
                  {url ? (
                    <a className="underline" href={url} target="_blank" rel="noopener noreferrer">
                      {localize('com_ui_continue_oauth')}
                    </a>
                  ) : (
                    <span role="status">{localize('com_ui_connecting')}</span>
                  )}
                  <button type="button" onClick={() => cancelOAuthFlow(name)}>
                    {localize('com_ui_cancel')}
                  </button>
                </div>
              )}
              {!connected && !waiting && (
                <button
                  className="rounded-lg border border-border-medium px-3 py-2 disabled:opacity-50"
                  disabled={pending || !connectionStatus}
                  type="button"
                  onClick={() => initializeServer(name)}
                >
                  {localize('com_ui_authenticate')}
                </button>
              )}
            </li>
          );
        })}
      </ul>
      <a
        className="underline"
        href="https://word.speralaw.com/api/auth/google/connections"
        target="_blank"
        rel="noopener noreferrer"
      >
        {localize('com_ui_google_connections_word')}
      </a>
    </section>
  );
}
