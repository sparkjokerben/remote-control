/** 远控动作控制器契约：Host 实现，Host 命令与控制路由共用。 */
export interface RemoteCommandResult {
  kind: 'success' | 'error'
  text: string
}

export interface RemoteCommandController {
  session(sessionId: string, enabled: boolean): Promise<RemoteCommandResult>
  status(): Promise<RemoteCommandResult>
  approve(safetyNumber: string): Promise<RemoteCommandResult>
  reset(value: string): Promise<RemoteCommandResult>
  /** 查看或自定义宿主在小程序远控列表里的标题。 */
  name(value?: string): Promise<RemoteCommandResult>
  /** 当前宿主显示名（自定义优先，否则配置默认值）。 */
  hostName(): Promise<string>
  login(callbackUrl?: string): Promise<RemoteCommandResult>
  logout(): Promise<RemoteCommandResult>
}
