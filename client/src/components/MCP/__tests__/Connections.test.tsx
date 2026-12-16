import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import Connections from '../Connections';

const mockManager = jest.fn();
jest.mock('~/hooks', () => ({
  useLocalize: () => (key: string) => key,
  useMCPServerManager: (options: object) => mockManager(options),
}));

function setup() {
  const manager = {
    isLoading: false,
    initializeServer: jest.fn(),
    cancelOAuthFlow: jest.fn(),
    isInitializing: () => false,
    getOAuthUrl: jest.fn(),
    connectionStatus: {
      'workspace-mcp': { connectionState: 'connected' },
      'workspace-mcp-appscript': { connectionState: 'disconnected' },
    },
    availableMCPServers: [
      { serverName: 'workspace-mcp' },
      { serverName: 'workspace-mcp-appscript' },
    ],
  };
  mockManager.mockReturnValue(manager);
  return manager;
}

test('shows only authorized configured services and never starts an OAuth flow on page load', () => {
  const manager = setup();
  const { rerender } = render(<Connections />);
  expect(mockManager).toHaveBeenCalledWith({ selectOnConnect: false });
  expect(screen.getByRole('status')).toHaveTextContent('com_ui_google_connections_ready');
  expect(screen.getByRole('link')).toHaveAttribute(
    'href',
    'https://word.speralaw.com/api/auth/google/connections',
  );
  expect(manager.initializeServer).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button'));
  expect(manager.initializeServer).toHaveBeenCalledWith('workspace-mcp-appscript');
  mockManager.mockReturnValue({
    ...manager,
    availableMCPServers: [
      { serverName: 'workspace-mcp', dbId: 'custom' },
      { serverName: 'workspace-mcp-appscript', consumeOnly: true },
      { serverName: 'other' },
    ],
  });
  rerender(<Connections />);
  expect(screen.getByRole('status')).toHaveTextContent('com_ui_google_connections_unavailable');
  expect(screen.queryByRole('button')).toBeNull();
});

test('one pending flow at a time, with a way to continue or cancel', () => {
  const manager = setup();
  manager.connectionStatus['workspace-mcp'].connectionState = 'disconnected';
  manager.getOAuthUrl.mockImplementation((name: string) =>
    name === 'workspace-mcp' ? 'https://example.invalid/authorize' : undefined,
  );
  render(<Connections />);
  expect(screen.getByRole('button', { name: 'com_ui_authenticate' })).toBeDisabled();
  expect(screen.getByRole('link', { name: 'com_ui_continue_oauth' })).toHaveAttribute(
    'rel',
    'noopener noreferrer',
  );
  fireEvent.click(screen.getByRole('button', { name: 'com_ui_cancel' }));
  expect(manager.cancelOAuthFlow).toHaveBeenCalledWith('workspace-mcp');
});

test('loading and failed connections do not start new authorizations automatically', () => {
  const manager = setup();
  manager.isLoading = true;
  manager.availableMCPServers = [];
  const { rerender } = render(<Connections />);
  expect(screen.getByRole('status')).toHaveTextContent('com_ui_loading');
  const failed = setup();
  failed.connectionStatus['workspace-mcp-appscript'].connectionState = 'error';
  rerender(<Connections />);
  expect(screen.getByRole('button')).toBeEnabled();
  expect(failed.initializeServer).not.toHaveBeenCalled();
});
