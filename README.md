# Kanadroute 示例插件：TRAECN

TRAECN 中国个人版（toC）插件。支持桌面端 storage.json 密文解密导入、回调 URL 登录、ECDSA P-256 设备证明刷新、User-Agent: node 抗风控、单账号亲和隔离及 Fail-Closed WAL 幂等每日签到。

独立仓库：[KanadrouteProject/kanadroute-plugin-trae](https://github.com/KanadrouteProject/kanadroute-plugin-trae)

本仓库同时作为 [Kanadroute 主仓库](https://github.com/KanadrouteProject/Kanadroute) 的 Git submodule，挂载路径为 `plugins/traecn`。

## 能力概览

- 区域：`cn`
- 认证：OAuth 回调 URL（支持 `AuthCode`、`authCodeInfo`、`userJwt`），以及桌面端密文导入
- 默认单账号亲和，故障转移默认关闭
- 模型目录读取最大上下文、思考强度、简介与计费字段
- 插件图标：根目录 `icon.png`
- 侧边栏工作区：TRAECN 账号页

## 安装到 Kanadroute

在已安装 Kanadroute 的环境中执行：

```powershell
uv run kanadroute plugin validate .
uv run kanadroute plugin pack . -o dist/traecn-1.0.0.zip
```

以 `Root` 登录控制台 →「插件中心」→「上传插件包 (.zip)」。热加载成功后，左侧 **插件工作区** 会显示本插件菜单，并默认使用 `icon.png`。

主仓库已通过 Git submodule 挂载本仓库到 `plugins/traecn`。克隆主仓库后执行 `git submodule update --init --recursive`，即可作为内置插件加载。

## 使用说明

1. 打开插件工作区或「上游账号池」。
2. 通过 OAuth 添加账号，或导入 TRAECN 桌面端 `storage.json` 密文。
3. 可查询签到状态、执行每日签到、查看 60 天签到记录、刷新令牌。
4. 签到使用 Fail-Closed WAL，避免重复提交产生副作用。签到产品逻辑保持原样，不改为终身一次。

主项目与开发文档见 [KanadrouteProject/Kanadroute](https://github.com/KanadrouteProject/Kanadroute)。

## 开源协议

本插件采用 **MIT License** 开源，详见 [LICENSE](LICENSE)。
