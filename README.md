# NinebotKeyDroid —— 九号车蓝牙凭证取证（安卓版）

NinebotKey（iOS）的安卓等价物。协议实现参照 CarWithin（AGPL-3.0）的九号车辆配对模块
`NinebotBleProtocol.kt` / `NinebotVehicleBle.kt`（android-v1.0.7），按其字节行为全新编写。

**功能**：扫车 → 读认证参数(0x5B) → **验证已有密码** 或 **配对生成新密码（按车上 P 键）** → 导出凭证 JSON（可直接填 NinebotDash 的 SN / 密码 / 蓝牙名 三要素）。

- 密码由手机本地 `SecureRandom` 生成，16 或 32 字节可选（NinebotDash 两者都认，Enc2 密钥只取前 16 字节）。
- 不经过任何服务器；凭证同时落一份 JSONL 到应用外部目录：
  `/sdcard/Android/data/com.example.ninebotkeydroid/files/ninebot_credentials.jsonl`
- 最低 Android 8.0（API 26）；零第三方依赖，只有 Kotlin 标准库 + 框架 API。

## 构建

用 Android Studio（Hedgehog 2023.1.1 及以上）打开本项目，或命令行（需 JDK 17）：

```bash
./gradlew assembleDebug        # Windows: gradlew.bat assembleDebug
```

产物：`app/build/outputs/apk/debug/app-debug.apk`。
工具链：AGP 8.2.2 / Gradle 8.5 / Kotlin 1.9.22 / compileSdk 34。

## 使用

1. 车通电 → 「扫描九号车辆」→ 列表选车（显示 ver / SN 长度 / RSSI）。
2. 连接成功后自动读认证参数，界面显示 `authParam` 与 `SN`。
3. **验证已有密码**：把 32/64 位 hex 粘进密码框 → 「验证密码」。
   - `idx=1` → 密码有效；`idx=0` → 协议通但密码不对；帧认证失败 → 密码不对或车不走 Enc2。
4. **配对生成新凭证**：选密码长度 → 「配对生成新密码」→ 等提示后**短按车上 P 键**（60 秒内）
   → 车回 `idx=1` → 凭证 JSON 显示、自动复制/分享、落文件。
5. 日志区记录所有帧方向与命令字；重要事件同时写 logcat（过滤 `NinebotKeyDroid`）。

## 凭证 JSON 格式

```json
{
  "sn": "…hex…",
  "pwd": "…64位hex（16字节密码则为32位）…",
  "bt_name": "车辆蓝牙名",
  "auth_param": "…16字节hex…",
  "adv_version": 2,
  "created_at": "yyyy-MM-dd HH:mm:ss",
  "tool": "NinebotKeyDroid"
}
```

## 必须知道的事

- `0x5C SET_PWD` 会**覆盖车端保存的密码**：配对成功后官方"九号出行"会提示重新配对（顶号）；
  在官方 App 重新走一次配对即可恢复，但本 App / CarWithin / NinebotDash 的旧凭证随即失效。
- 广播 `ver=3`（Gen3）的车可能不走 Enc2（0x5B 无响应），走云端 session-token，本工具不支持。
- 加密与 CarWithin / NinebotDashX 逐字节一致（AES-128 自定义 CTR + CBC-MAC、5A A5 帧、
  tx/rx 32 位防重放）。互操作向量：CarWithin 的 `NinebotBleProtocolTest` 与 NinebotKey 的
  iOS 向量均可在本实现上复算。

## 风险提示与免责声明

- **凭证等同车钥匙**：导出的密码可用于连接并认证车辆。请妥善保管导出的 JSON 与密码，
  不要分享或公开；怀疑泄露时在官方 App 重新配对一次即可让旧密码全部失效。
- **配对会顶掉其他持有者**：`0x5C` 覆盖车端保存的密码——配对成功后官方"九号出行"及
  CarWithin、NinebotDash 等工具的旧凭证将全部失效，需各自重新配对恢复。
- **仅限自有或已授权车辆**：请只对你拥有或已获明确授权的车辆使用本工具；对他人车辆
  擅自操作可能违反相关法律法规，一切后果由使用者自行承担。
- **非官方工具**：本项目与九号公司（Ninebot）无任何关联，名称仅描述用途；实现基于
  社区逆向的私有协议，车端固件更新可能导致功能失效或行为异常。
- **按"现状"提供**：本项目不提供任何明示或默示的担保。因使用或滥用本软件造成的任何
  直接或间接损失（包括但不限于车辆功能异常、需重新配对、数据丢失），由使用者自行承担。
- **合规使用**：禁止将本软件用于任何违反法律法规或侵害他人权益的用途。

## 致谢与参考项目

开发过程中参考了以下开源项目的协议分析与实践经验，在此致谢：

- [xmz28/CarWithin](https://github.com/xmz28/CarWithin)（AGPL-3.0）：参考其九号车辆蓝牙配对实现——
  Enc2 加密（AES-128 自定义 CTR + CBC-MAC、SHA-1 密钥派生、tx/rx 32 位防重放）、
  `5A A5` 帧格式与字节流重组、Nordic UART（6e400001/0002/0003）通道、
  0x5B 读认证参数 / 0x5C 配对（P 键确认）/ 0x5D 密钥认证的状态机与超时重试策略，
  以及车辆广播（0x0F1F/0x434E/0x424E）解析规范。
  其 iOS 互操作测试向量已用于本项目加密实现的逐字节验证。

## 许可

- 本项目协议实现参照 AGPL-3.0 的 CarWithin 编写，属其衍生作品，故以
  **AGPL-3.0-only**（GNU Affero General Public License v3.0，仅此版本）发布，见 [LICENSE](LICENSE)。
  衍生原因是许可要求，不能改为 GPL/MIT 等其他许可。任何复制、修改或衍生分发均须
  遵守 AGPL-3.0：保留版权与许可声明、以相同许可开源完整对应源码（含网络交互使用场景）。
- 九号（Ninebot）、NinebotDash、NinebotKey、CarWithin 等名称归各自权利人所有，
  本项目与之均无隶属或背书关系，名称仅作描述用途。
