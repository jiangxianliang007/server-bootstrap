# server-bootstrap 中文使用指南

[English](README.md) · [安全基线](#baseline) · [报告分析 Skill](.agents/skills/daily-inspection/SKILL.md)

在控制机上安装 Python 3 和 Ansible，进入仓库根目录。目标机需要允许 SSH 登录和 sudo 提权。下面的 IP 是文档示例，请替换为自己的服务器地址。巡检只读取目标机状态，报告保存在运行命令的控制机上。

## 第一次巡检

只有一台服务器时，直接指定 IP 和登录用户，无需填写清单。

```bash
./bootstrap hosts --host 192.0.2.10 -u ubuntu
./bootstrap check --host 192.0.2.10 -u ubuntu --issues
./bootstrap report
```

第一条只列出目标，第二条执行安全和健康检查，第三条列出最新 HTML 和 JSON 的路径。去掉 `--issues` 可以看到通过项。只查一类时，把 `check` 改成 `security` 或 `health`。

已有清单可以直接使用。省略 `-i` 时，会自动选择 `inventory/host.ini` 和 `inventory/hosts.ini` 中唯一存在的文件。两个都存在时需明确指定。清单中的 `ansible_user` 优先于 `-u`。

```bash
./bootstrap hosts -i inventory/host.ini --group servers
./bootstrap check -i inventory/host.ini --group servers --issues
```

CLI 固定使用巡检标签。原来的 Ansible 命令也可以继续使用，单 IP 后面的逗号需要保留。直接运行没有标签的 site.yml 会执行安装任务。

```bash
ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags security_check,health_check
```

<a id="baseline"></a>
## 按服务器配置安全基线

把下列示例按实际用途调整后放在私有文件 `../server-config/baseline.yml`。只填写已经核实的项目。不要直接把当前观察到的所有账号和端口加入允许列表。

```yaml
security_baseline:
  allowed_sudo_users: [ubuntu]
  allowed_docker_users: [ckb]
  expected_ports: [22, 80, 443, 8220]
  required_services: [docker, nginx, vector, node_exporter]
  firewall_provider: aws_security_group
```

```bash
./bootstrap security --host 192.0.2.10 -u ubuntu -e @../server-config/baseline.yml --issues
```

- 未配置基线时保留原有检查。账号列表允许指定组成员，包含本地账号的主组。空列表表示不允许任何成员。docker 组通常具有接近 root 的权限。sudo 组检查不覆盖所有 sudoers 授权。
- `expected_ports` 检查所有通配地址监听的 TCP 端口。未列出的端口告警，列出的端口无需全部开启。空列表禁止任何通配监听。请单独确认 8220 仅允许监控来源访问。
- `required_services` 在默认的 auditd、fail2ban 和自动升级定时器检查之外增加服务。可写服务名、完整的 .service 或 .timer 单元名。
- `firewall_provider: aws_security_group` 提醒人工核实云端入站规则，显示 UNKNOWN，仍保留 UFW 检查。使用 UFW 时可以省略此项。严格模式下 UNKNOWN 也会导致检查失败。
- 组成员允许列表与 SSH 登录历史相互独立。登录来源和公钥指纹需另外配置，见 [SSH 登录历史](README.md#ssh-login-history-and-reboot-diagnostics)。

多台机器策略不同时，在私有清单旁的 `host_vars/web01.yml` 或 `group_vars/web.yml` 分别定义完整基线。文件名对应清单中的主机别名或组名。命令行 `-e` 会覆盖所选主机的对应变量。各项目的 Nginx、Vector 配置及真实清单也建议留在私有仓库。

## 查看变化

同一范围再次巡检后，命令末尾会自动显示与上一次同类报告的差异，省略重复的持续告警。历史记录按控制机上的 `reports/时间戳/` 保存，单独执行健康巡检不会影响安全报告的查找。

```bash
./bootstrap report
./bootstrap diff --issues
./bootstrap diff --kind health
./bootstrap diff --kind security --issues --json
```

| 状态 | 如何处理 |
| --- | --- |
| NEW / ESCALATED | 优先确认新告警或风险升高的原因 |
| ONGOING / CHANGED | 复查持续存在的问题或变化的数值，结合当前级别判断 |
| UNKNOWN / VERIFIED | 检查结果变得无法确认，或重新获得明确结果。VERIFIED 仍可能有告警 |
| POLICY_CHANGED | 组成员或端口策略变动，或旧报告缺少对应策略标识。先核对策略再判断是否恢复 |
| RESOLVED | 原来的告警本次明确通过 |
| MISSING_HOST / MISSING_CHECK / UNAVAILABLE | 核对巡检范围、日志时间窗口和采集失败原因 |
| NEW_HOST / RESTORED_HOST / NEW_CHECK | 首次出现或重新取得数据，按当前报告核实 |

不同环境或分组建议每次使用相同且独立的 `--report-dir ../server-config/reports/web`，查看和对比时也传入此参数。CLI 需要时间戳目录。关闭保存、无匹配主机或改用独立平铺目录时，找不到本次文件会返回非零状态。仅需控制台输出时直接用 Ansible 加 `-e report_save=false`。

如果在远程控制机执行，可以把 `./bootstrap report` 列出的 HTML 用 scp 下载到电脑后打开。报告包含账号、来源地址和密钥指纹，请勿公开托管。在 Codex 中可使用 `$daily-inspection 分析最近两次报告，按优先级列出新增风险和建议`，默认只读本地文件。

## 安装与加固

用 `ansible-playbook -i inventory/host.ini site.yml --tags 标签名` 选择任务。先核对目标和角色支持的系统版本，详细参数见[英文文档](README.md)。

| 标签 | 用途和注意事项 |
| --- | --- |
| users,ssh_keys | 创建 ckb 并添加公钥。先运行 `ansible-galaxy collection install -r requirements.yml`，再按[用户示例](README.md#users-and-ssh-public-keys)准备私有变量 |
| node_exporter,docker,nginx | 按需安装，升级前核对版本和变更窗口 |
| vector | 默认使用 ckb 运行，保留已有 vector.yaml |
| fail2ban | 同时传入 `-e fail2ban_enabled=true` |
| auditd | 安装审计服务，先核对现有规则 |
| security_hardening | 默认关闭所有加固开关。先验证非 root 密钥登录、免交互 sudo 和恢复控制台，再逐台[预览和应用](README.md#optional-security-hardening) |
