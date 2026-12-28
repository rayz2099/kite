import {
  KiteService,
  type ActivitySnapshot,
  type AgentConfig,
  type AgentStatus,
  type AppState,
  type CaptureFilter,
  type CaptureGroups,
  type CaptureListResult,
  type Config as RuleSetConfig,
  type ConnectionSummary,
  type CoreStatus,
  type CustomRule,
  type CustomRuleSet,
  type DnsConfig,
  type Entry,
  type EntrySummary,
  type GroupCount,
  type HostEntry,
  type ItemStatus,
  type Group as MITMGroup,
  type MITMStatus,
  type OnboardingInfo,
  type PolicyGroup,
  type Presets,
  type RewriteRule,
  type RouteMatchResult,
  type RuleConfig,
  type RuleSetState,
  type RuleSetSyncSummary,
  type Scope,
  type Settings,
  type SkillTarget,
  type SubscriptionItem,
  type SyncItemResult,
  type SyncResult,
  type TrafficBucket,
  type UpdateAgentConfigRequest,
  type UpdateInfo,
  type UpdateSettingsRequest,
} from "../mygo";

export type OutboundMode = "rule" | "global" | "direct";
export type ThemePref = "system" | "light" | "dark";
export type LogLevel = "error" | "info" | "debug";
export type LogSource = "gui" | "helper";
export type RuleMatchType =
  | "domain"
  | "domain_suffix"
  | "domain_keyword"
  | "ip_cidr"
  | "process_name";
export type RuleAction = "proxy" | "direct" | "reject";
export type RuleSetFormat = "binary" | "source";
export type DNSStrategy = "prefer_ipv4" | "ipv4_only" | "prefer_ipv6";

export type SubscriptionFormat =
  | "auto"
  | "clash"
  | "ss-url"
  | "ss-url-b64"
  | "singbox";

export type {
  ActivitySnapshot,
  AgentConfig,
  AgentStatus,
  AppState,
  CaptureFilter,
  CaptureGroups,
  CaptureListResult,
  ConnectionSummary,
  CoreStatus,
  CustomRule,
  CustomRuleSet,
  DnsConfig,
  Entry,
  EntrySummary,
  GroupCount,
  HostEntry,
  ItemStatus,
  MITMGroup,
  MITMStatus,
  OnboardingInfo,
  PolicyGroup,
  Presets,
  RewriteRule,
  RouteMatchResult,
  RuleConfig,
  RuleSetConfig,
  RuleSetState,
  RuleSetSyncSummary,
  Scope,
  Settings,
  SkillTarget,
  SubscriptionItem,
  SyncItemResult,
  SyncResult,
  TrafficBucket,
  UpdateAgentConfigRequest,
  UpdateInfo,
  UpdateSettingsRequest,
};

/** 新增或编辑订阅表单入参，保持前端组件与 IPC 契约解耦。 */
export interface AddSubscriptionInput {
  name: string;
  url: string;
  format: SubscriptionFormat;
  useProxy: boolean;
  excludePattern: string;
}

export type UpdateSubscriptionInput = AddSubscriptionInput;

/** 读取当前 Core 的实时活动快照（速率、连接与流量分布）。 */
export async function getActivity(): Promise<ActivitySnapshot> {
  return KiteService.activity();
}

/** 对运行中的 Core 发起实时路由匹配与 DNS 解析诊断。 */
export async function matchRoute(
  target: string,
  port = 0,
  network = "tcp",
): Promise<RouteMatchResult> {
  return KiteService.matchRoute(target, port, network);
}

/** 读取当前完整运行态，供页面初始化与变更后同步。 */
export async function getState(): Promise<AppState> {
  return KiteService.getState();
}

/** 读取持久化客户端设置、登录项状态与日志路径。 */
export async function getSettings(): Promise<Settings> {
  return KiteService.getSettings();
}

/** 增量更新客户端设置并按需触发运行中 Core 热重载。 */
export async function updateSettings(
  req: UpdateSettingsRequest,
): Promise<Settings> {
  return KiteService.updateSettings(req);
}

/** 启动内置 Core。 */
export async function startCore(): Promise<CoreStatus> {
  return KiteService.startCore();
}

/** 停止内置 Core。 */
export async function stopCore(): Promise<CoreStatus> {
  return KiteService.stopCore();
}

/** 切换 TUN 虚拟网卡代理开关。 */
export async function toggleTUN(enabled: boolean): Promise<CoreStatus> {
  return KiteService.setTUNEnabled(enabled);
}

/** 独立切换本地系统代理（HTTP/SOCKS5）开关。 */
export async function setSystemProxyEnabled(
  enabled: boolean,
): Promise<CoreStatus> {
  return KiteService.setSystemProxyEnabled(enabled);
}

/** 切换全局出站模式（rule / global / direct）。 */
export async function setMode(mode: OutboundMode): Promise<CoreStatus> {
  return KiteService.setMode(mode);
}

/** 获取全部策略组及其当前选中节点与最近测速结果。 */
export async function getPolicyGroups(): Promise<PolicyGroup[]> {
  return KiteService.policyGroups();
}

/** 在指定策略组内切换当前出站节点。 */
export async function selectOutbound(
  group: string,
  outbound: string,
): Promise<void> {
  return KiteService.selectOutbound(group, outbound);
}

/** 对单个策略组内所有节点执行 URL 测速。 */
export async function testGroupLatency(
  group: string,
): Promise<Record<string, number>> {
  return KiteService.urlTestGroup(group);
}

/** 对单个出站节点执行 URL 测速并返回毫秒延迟。 */
export async function testOutboundLatency(outbound: string): Promise<number> {
  return KiteService.urlTestOutbound(outbound);
}

/** 列出全部已配置的订阅源。 */
export async function listSubscriptions(): Promise<SubscriptionItem[]> {
  return KiteService.listSubscriptions();
}

/** 新增远程或本地文件订阅源并生成初始草稿。 */
export async function addSubscription(
  input: AddSubscriptionInput,
): Promise<SubscriptionItem> {
  return KiteService.addSubscription(
    input.name,
    input.url,
    input.format,
    input.useProxy,
    input.excludePattern,
  );
}

/** 更新已有订阅源的名称、来源地址、格式、代理偏好与节点排除正则。 */
export async function updateSubscription(
  id: string,
  input: UpdateSubscriptionInput,
): Promise<SubscriptionItem> {
  return KiteService.updateSubscription(
    id,
    input.name,
    input.url,
    input.format,
    input.useProxy,
    input.excludePattern,
  );
}

/** 打开原生文件选择器并返回本地订阅或配置文件路径，取消时返回空字符串。 */
export async function pickSubscriptionFile(): Promise<string> {
  return KiteService.pickSubscriptionFile();
}

/** 获取本机可用的非回环局域网 IPv4 地址列表。 */
export async function getLANIPs(): Promise<string[]> {
  return KiteService.getLANIPs();
}

/** 更新指定订阅源的自定义节点排除正则。 */
export async function updateSubscriptionFilter(
  id: string,
  excludePattern: string,
): Promise<SubscriptionItem> {
  return KiteService.updateSubscriptionFilter(id, excludePattern);
}

/** 删除指定订阅源。 */
export async function deleteSubscription(id: string): Promise<void> {
  return KiteService.deleteSubscription(id);
}

/** 按指定直连/代理模式拉取远程订阅并写入草稿，不中断运行中的 Core。 */
export async function refreshSubscription(
  id: string,
  useProxy: boolean,
): Promise<SubscriptionItem> {
  return KiteService.refreshSubscription(id, useProxy);
}

/** 持久化切换指定订阅源的拉取模式（直连或走本地代理）。 */
export async function setSubscriptionProxy(
  id: string,
  useProxy: boolean,
): Promise<SubscriptionItem> {
  return KiteService.setSubscriptionProxy(id, useProxy);
}

/** 校验草稿并原子切换为生效配置档。 */
export async function applySubscription(id: string): Promise<CoreStatus> {
  return KiteService.applySubscription(id);
}

/** 触发系统特权后台服务的安装或重装。 */
export async function installHelper(): Promise<void> {
  return KiteService.installHelper();
}

/** 触发系统特权后台服务的卸载。 */
export async function uninstallHelper(): Promise<void> {
  return KiteService.uninstallHelper();
}

/** 使用系统文件管理器打开日志目录。 */
export async function openLogDir(): Promise<void> {
  return KiteService.openLogDir();
}

/** 读取 GUI 或后台服务日志文件的最近若干行。 */
export async function recentLogs(
  source: LogSource,
  limit = 120,
): Promise<string[]> {
  return KiteService.recentLogs(source, limit);
}

/** 检查 GitHub Release 是否有新版本，支持直连或走本地代理。 */
export async function checkUpdate(useProxy: boolean): Promise<UpdateInfo> {
  return KiteService.checkUpdate(useProxy);
}

/** 下载最新版本安装包并校验 SHA-256 后自动安装重启，支持直连或走本地代理。 */
export async function installUpdate(useProxy: boolean): Promise<void> {
  return KiteService.installUpdate(useProxy);
}

/** 使用系统默认浏览器打开官方 GitHub Release 页面。 */
export async function openReleaseURL(rawURL: string): Promise<void> {
  return KiteService.openReleaseURL(rawURL);
}

/** 读取 Kite 分流规则预设与自定义规则配置。 */
export async function getRuleConfig(): Promise<RuleConfig> {
  return KiteService.getRuleConfig();
}

/** 保存 Kite 分流规则配置并在运行中按需热重载。 */
export async function updateRuleConfig(cfg: RuleConfig): Promise<RuleConfig> {
  return KiteService.updateRuleConfig(cfg);
}

/** 将 Kite 分流规则配置恢复为内置默认值。 */
export async function resetRuleConfig(): Promise<RuleConfig> {
  return KiteService.resetRuleConfig();
}

/** 读取 Kite 分流 DNS 配置。 */
export async function getDNSConfig(): Promise<DnsConfig> {
  return KiteService.getDNSConfig();
}

/** 保存 Kite 分流 DNS 配置并在运行中按需热重载。 */
export async function updateDNSConfig(cfg: DnsConfig): Promise<DnsConfig> {
  return KiteService.updateDNSConfig(cfg);
}

/** 将 Kite 分流 DNS 配置恢复为内置默认值。 */
export async function resetDNSConfig(): Promise<DnsConfig> {
  return KiteService.resetDNSConfig();
}

/** 读取规则集同步配置与本地缓存状态列表。 */
export async function getRuleSetState(): Promise<RuleSetState> {
  return KiteService.getRuleSetState();
}

/** 更新规则集自动同步配置并返回最新状态。 */
export async function updateRuleSetConfig(
  cfg: RuleSetConfig,
): Promise<RuleSetState> {
  return KiteService.updateRuleSetConfig(cfg);
}

/** 立即同步全部内置与已启用的远程自定义规则集。 */
export async function syncRuleSets(): Promise<RuleSetSyncSummary> {
  return KiteService.syncRuleSets();
}

/** 新增自定义规则集并返回最新规则集状态。 */
export async function addCustomRuleSet(
  cs: CustomRuleSet,
): Promise<RuleSetState> {
  return KiteService.addCustomRuleSet(cs);
}

/** 删除指定 Tag 的自定义规则集并返回最新规则集状态。 */
export async function deleteCustomRuleSet(tag: string): Promise<RuleSetState> {
  return KiteService.deleteCustomRuleSet(tag);
}

/** 切换指定订阅源是否由 Kite 接管分流规则与分流 DNS。 */
export async function setSubscriptionKiteRules(
  id: string,
  enabled: boolean,
): Promise<SubscriptionItem> {
  return KiteService.setSubscriptionKiteRules(id, enabled);
}

/** 读取当前 MITM 解密开关、抓包范围、Root CA 信任状态与内存抓包统计。 */
export async function getMITMStatus(): Promise<MITMStatus> {
  return KiteService.getMITMStatus();
}

/** 开启或关闭 HTTPS/HTTP 明文解密开关，并在 Core 运行中时尝试热更新。 */
export async function setMITMEnabled(enabled: boolean): Promise<MITMStatus> {
  return KiteService.setMITMEnabled(enabled);
}

/** 暂停或恢复向内存抓包环形缓冲区写入新事件。 */
export async function setMITMPaused(paused: boolean): Promise<MITMStatus> {
  return KiteService.setMITMPaused(paused);
}

/** 添加并持久化抓包范围规则（域名、进程或客户端 IP），运行中同步热加载。 */
export async function addMITMScope(scope: Scope): Promise<MITMStatus> {
  return KiteService.addMITMScope(scope);
}

/** 按 ID 删除抓包范围规则，运行中同步从内存引擎移除。 */
export async function removeMITMScope(id: string): Promise<MITMStatus> {
  return KiteService.removeMITMScope(id);
}

/** 将 Kite Root CA 安装到当前操作系统的受信任根证书存储。 */
export async function installMITMCA(): Promise<MITMStatus> {
  return KiteService.installMITMCA();
}

/** 读取 PEM 格式 Root CA 公钥证书文本，供手工拷贝与导入。 */
export async function exportMITMCACertPEM(): Promise<string> {
  return KiteService.exportMITMCACertPEM();
}

/** 启动局域网移动端证书分发 HTTP 服务并返回二维码连接指引。 */
export async function startMITMOnboarding(): Promise<OnboardingInfo> {
  return KiteService.startMITMOnboarding();
}

/** 关闭局域网移动端证书分发 HTTP 服务，释放临时端口。 */
export async function stopMITMOnboarding(): Promise<void> {
  return KiteService.stopMITMOnboarding();
}

/** 按进程、客户端 IP、域名与关键词筛选查询内存抓包摘要列表及分组统计。 */
export async function listMITMCaptures(
  filter: CaptureFilter,
): Promise<CaptureListResult> {
  return KiteService.listMITMCaptures(filter);
}

/** 读取单条抓包记录的完整明文请求/响应头与正文详情。 */
export async function getMITMCaptureDetail(id: string): Promise<Entry> {
  return KiteService.getMITMCaptureDetail(id);
}

/** 清空内存中的所有抓包缓冲区条目。 */
export async function clearMITMCaptures(): Promise<void> {
  return KiteService.clearMITMCaptures();
}

/** 将指定 ID 的抓包条目格式化为可直接执行的单行 cURL 命令。 */
export async function exportMITMCURL(id: string): Promise<string> {
  return KiteService.exportMITMCURL(id);
}

/** 按当前筛选条件将抓包记录导出为 HAR 1.2 JSON 文本。 */
export async function exportMITMHAR(filter: CaptureFilter): Promise<string> {
  return KiteService.exportMITMHAR(filter);
}

/** 弹出系统原生保存对话框（默认填充文件名）并将 HAR 文件写入所选目录，取消时返回空字符串。 */
export async function saveMITMHAR(filter: CaptureFilter): Promise<string> {
  return KiteService.saveMITMHAR(filter);
}

/** 批量解析抓包进程对应的系统原生应用图标（返回 processName -> PNG Data URL）。 */
export async function getMITMProcessIcons(
  targets: Record<string, string>,
): Promise<Record<string, string>> {
  return KiteService.getMITMProcessIcons(targets);
}

/** 新增并持久化一条 HTTP 重写规则，Core 运行中时热同步生效。 */
export async function addMITMRewrite(rule: RewriteRule): Promise<MITMStatus> {
  return KiteService.addMITMRewrite(rule);
}

/** 更新现有 HTTP 重写规则，Core 运行中时同步热更新或卸载。 */
export async function updateMITMRewrite(rule: RewriteRule): Promise<MITMStatus> {
  return KiteService.updateMITMRewrite(rule);
}

/** 按 ID 移除 HTTP 重写规则。 */
export async function removeMITMRewrite(id: string): Promise<MITMStatus> {
  return KiteService.removeMITMRewrite(id);
}

/** 切换指定 HTTP 重写规则的启用态并热同步至 Core。 */
export async function toggleMITMRewrite(
  id: string,
  enabled: boolean,
): Promise<MITMStatus> {
  return KiteService.toggleMITMRewrite(id, enabled);
}

/** 切换是否跳过图片/视频等静态媒体 Body 缓冲。 */
export async function setMITMSkipMediaBody(skip: boolean): Promise<MITMStatus> {
  return KiteService.setMITMSkipMediaBody(skip);
}

/** 新增 MITM 联调场景分组。 */
export async function addMITMGroup(group: MITMGroup): Promise<MITMStatus> {
  return KiteService.addMITMGroup(group);
}

/** 更新 MITM 联调场景分组。 */
export async function updateMITMGroup(group: MITMGroup): Promise<MITMStatus> {
  return KiteService.updateMITMGroup(group);
}

/** 移除 MITM 联调场景分组（子规则归入默认分组）。 */
export async function removeMITMGroup(id: string): Promise<MITMStatus> {
  return KiteService.removeMITMGroup(id);
}

/** 一键启停整个 MITM 联调场景分组。 */
export async function toggleMITMGroup(
  id: string,
  enabled: boolean,
): Promise<MITMStatus> {
  return KiteService.toggleMITMGroup(id, enabled);
}

/** 读取本地 Agent 接入状态（HTTP MCP 监听态、Token、安全策略与外部客户端 Skill 状态）。 */
export async function getAgentStatus(): Promise<AgentStatus> {
  return KiteService.getAgentStatus();
}

/** 更新本地 Agent MCP 配置与安全策略（支持热启停 HTTP MCP 服务）。 */
export async function updateAgentConfig(
  req: UpdateAgentConfigRequest,
): Promise<AgentStatus> {
  return KiteService.updateAgentConfig(req);
}

/** 轮换本地 HTTP MCP 使用的 Bearer Token 并立即生效。 */
export async function rotateAgentToken(): Promise<AgentStatus> {
  return KiteService.rotateAgentToken();
}

/** 将内置 Kite Skill（含桌面端及 Pinky 联动抓包指南）安装或更新到目标外部 Agent。 */
export async function installAgentSkill(
  targetId: string,
): Promise<AgentStatus> {
  return KiteService.installAgentSkill(targetId);
}

/** 从指定外部 Agent 目录卸载 Kite Skill。 */
export async function uninstallAgentSkill(
  targetId: string,
): Promise<AgentStatus> {
  return KiteService.uninstallAgentSkill(targetId);
}
