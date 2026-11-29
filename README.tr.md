<p align="center">
  <img src="assets/banner.svg" alt="kyros-mcp — Çapraz Platform MCP Sunucu Yöneticisi, Politika Ağ Geçidi ve Modüler Araç Paketi" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/rhymezip/kyros-mcp/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/rhymezip/kyros-mcp/ci.yml?label=CI%20(Linux%20%7C%20Win%20%7C%20macOS)&style=flat-square" alt="CI" /></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/MCP%20SDK-2.3.0-818CF8?style=flat-square" alt="MCP SDK 2.3.0" />
  <img src="https://img.shields.io/badge/platformlar-Linux%20%7C%20Windows%20%7C%20macOS-0EA5E9?style=flat-square" alt="Platformlar" />
  <img src="https://img.shields.io/badge/mypy-strict-10B981?style=flat-square" alt="mypy strict" />
  <img src="https://img.shields.io/badge/ruff-0%20hata-F59E0B?style=flat-square" alt="ruff temiz" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/lisans-MIT-64748B?style=flat-square" alt="MIT Lisansı" /></a>
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <strong>Türkçe</strong> ·
  <a href="ARCHITECTURE.md">Mimari</a> ·
  <a href="SECURITY.md">Güvenlik</a> ·
  <a href="CONTRIBUTING.md">Katkı Rehberi</a>
</p>

---

## `kyros-mcp` Nedir?

`kyros-mcp`, Python 3.12+ ile yazılmış, çapraz platform (**Linux, Windows, macOS**) uyumlu, bağımsız bir **MCP Host, Fail-Closed Güvenlik Ağ Geçidi ve Modüler Araç Sunucu Paketidir**.

Hiçbir **UI, ses kütüphanesi veya LLM kilidi içermez** — yerel veya bulut herhangi bir LLM’i (`llama-server`, Gemma 4, OpenAI, Claude), herhangi bir ses motorunu (ör. `locavoice`) ya da harici 3. parti MCP sunucularını tek bir doğrulanmış izin, onay ve denetim sınırı arkasında birleştirir.

```mermaid
flowchart LR
    A["LLM / Sesli Ajan / CLI"] --> B["McpHub (Politika · Onay · Doğrulama · Denetim)"]
    B --> C["system (6 araç)"]
    B --> D["workspace (7 kök kilitli araç)"]
    B --> E["web (3 SSRF korumalı araç)"]
    B --> F["desktop (9 OS adaptörlü araç)"]
    B --> G["Harici 3. Parti MCP'ler (stdio / HTTP)"]
```

### Öne Çıkan Özellikler

- **Evrensel `McpHub`**: Dahili (in-process) sunucuları ve harici `stdio` / `streamable-http` MCP sunucularını tek katalog, şema ihracı ve yürütme ağ geçidinde birleştirir.
- **Varsayılan Kapalı (Default-Deny) Güvenlik Kapısı**: `allow_write`, `allow_network`, `allow_private_data`, `allow_external_servers`, `max_risk`, `denied_tools`, `allowed_servers` izinlerini ana makineye ait güvenilir `ExecutionContext` üzerinden denetler.
- **Tek Kullanımlık Kriptografik Onay**: Yüksek riskli veya onay gerektiren araçlar için `(session_id, operation_id, tool_name, arguments_sha256, server_name)` bileşimine ve süre sınırına bağlı tek kullanımlık onay jetonları üretir.
- **25 Çapraz Platform Dahili Araç**: Pydantic v2 (`extra="forbid"`) şemaları ve doğrulanmış `Evidence` çıktıları sunan `system`, `workspace`, `web` ve `desktop` sunucuları.
- **Çift Kullanım Modu**: İster Python kütüphanesi olarak (`list_openai_tools()` / `list_anthropic_tools()` / `call_tool()`), ister `kyros-mcp serve <sunucu>` ile Claude Desktop / Cursor / Antigravity için bağımsız `stdio` MCP sunucusu olarak çalıştırın.
- **Gizli Bilgi Maskeleyen Denetim Günlüğü**: API anahtarlarını, Bearer jetonlarını, PEM bloklarını ve URL kimlik bilgilerini otomatik sansürlerken SHA-256 dosya özetlerini korur.

---

## Hızlı Başlangıç

```bash
git clone https://github.com/rhymezip/kyros-mcp.git
cd kyros-mcp
uv sync --group dev

# 1. İşletim sistemi, MCP SDK, dahili sunucular ve masaüstü arka ucunu denetle
uv run kyros-mcp doctor

# 2. Keşfedilen tüm araçları listele (table, openai, anthropic veya json)
uv run kyros-mcp list --format table

# 3. Doğrulanmış salt okunur bir araç çalıştır
uv run kyros-mcp call system__get_cpu_memory

# 4. Herhangi bir dahili sunucuyu bağımsız stdio MCP sunucusu olarak başlat
uv run kyros-mcp serve system
```

<details>
<summary><strong>Örnek <code>kyros-mcp doctor</code> çıktısı</strong></summary>

```text
kyros-mcp doctor
  Python      : 3.13.15 (CPython)
  Platform    : Linux (x86_64)
  MCP SDK     : 2.3.0
  Config      : default
  Workspace   : (not set)
  Hub Healthy : True
  Desktop     : available=True (platform=linux)

SERVER     KIND     TRANSPORT   CONNECTED  TOOLS  ERROR
---------  -------  ----------  ---------  -----  -----
system     builtin  in-process  yes        6      -
workspace  builtin  in-process  yes        7      -
web        builtin  in-process  yes        3      -
desktop    builtin  in-process  yes        9      -
```

</details>

---

## 3 Satırda Python Kullanımı

```python
import asyncio
from kyros_mcp import HubConfig, McpHub

async def main() -> None:
    async with McpHub.from_config(HubConfig()) as hub:
        tools = await hub.list_openai_tools()
        outcome = await hub.call_tool("system__get_cpu_memory", {})
        print(len(tools), outcome.status, outcome.message)

asyncio.run(main())
```

OpenAI uyumlu (`llama-server` / Gemma 4 / OpenAI API) bir LLM ve ses modülüyle onay akışını ve doğrulanmış `Evidence` çıktılarını gösteren tam entegrasyon örneği için [examples/agent_loop.py](examples/agent_loop.py) dosyasına bakın.

---

## Dahili Modüler Sunucular (25 Araç)

Her sunucu bağımsızdır ve yapılandırmadan tek tek açılıp kapatılabilir:

| Sunucu | Araç | Çapraz Platform Uygulaması | Güvenlik Sınırı |
| :--- | :---: | :--- | :--- |
| **`system`** | **6** | Saf Python + `psutil` (Linux / Win / macOS) | Salt okunur; süreç `cmdline` veya `environ` asla sızdırılmaz |
| **`workspace`** | **7** | `pathlib` + atomik `os.replace` (Linux / Win / macOS) | Ana makine kök kilidi; `..`, Windows drive/UNC, symlink ve `.git` engeli; `expected_sha256` + çakışma kontrollü rollback |
| **`web`** | **3** | `httpx` + standart `html.parser` (Linux / Win / macOS) | SSRF koruması (özel/loopback/link-local/`169.254.169.254` engeli), DNS-rebinding IP sabitleme (`Host` + `sni_hostname`), her yönlendirmede doğrulama, 512 KiB akış sınırı |
| **`desktop`** | **9** | Modüler `linux.py` / `windows.py` / `macos.py` adaptörleri | Sıfır `shell=True`, sıfır marka hardcode’u, eksik OS aracında çökmeden `unsupported` dönüşü |

<details>
<summary><strong>Tam 25 araç matrisi (açmak için tıklayın)</strong></summary>

Tüm dahili araçlar `<sunucu>__<eylem>` adlandırma kuralını izler ve girdileri Pydantic v2 (`extra="forbid"`) ile doğrular.

| Sunucu | Araç | Erişim | Risk | Politika Bayrakları | Linux | Windows | macOS |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| `system` | `system__get_time` | `read` | `low` | — | Evet | Evet | Evet |
| `system` | `system__get_info` | `read` | `low` | — | Evet | Evet | Evet |
| `system` | `system__get_cpu_memory` | `read` | `low` | — | Evet | Evet | Evet |
| `system` | `system__get_disk_usage` | `read` | `low` | — | Evet | Evet | Evet |
| `system` | `system__get_battery` | `read` | `low` | — | Evet | Evet | Evet |
| `system` | `system__list_processes` | `read` | `low` | — | Evet | Evet | Evet |
| `workspace` | `workspace__list_tree` | `read` | `low` | `private_data` | Evet | Evet | Evet |
| `workspace` | `workspace__read_file` | `read` | `low` | `private_data` | Evet | Evet | Evet |
| `workspace` | `workspace__search_text` | `read` | `low` | `private_data` | Evet | Evet | Evet |
| `workspace` | `workspace__write_file` | `write` | `medium` | `private_data`, `side_effect="local"` | Evet | Evet | Evet |
| `workspace` | `workspace__make_directory` | `write` | `medium` | `private_data`, `side_effect="local"` | Evet | Evet | Evet |
| `workspace` | `workspace__diff_change` | `read` | `low` | `private_data` | Evet | Evet | Evet |
| `workspace` | `workspace__rollback_change` | `write` | `medium` | `private_data`, `side_effect="local"` | Evet | Evet | Evet |
| `web` | `web__search` | `read` | `low` | `network`, `side_effect="network_request"` | Evet | Evet | Evet |
| `web` | `web__fetch_page` | `read` | `low` | `network`, `side_effect="network_request"` | Evet | Evet | Evet |
| `web` | `web__extract_links` | `read` | `low` | `network`, `side_effect="network_request"` | Evet | Evet | Evet |
| `desktop` | `desktop__list_apps` | `read` | `low` | — | Evet | Evet | Evet |
| `desktop` | `desktop__open_app` | `write` | `medium` | `side_effect="system"` | Evet | Evet | Evet |
| `desktop` | `desktop__open_url` | `write` | `medium` | `network`, `requires_confirmation`, `side_effect="external"` | Evet | Evet | Evet |
| `desktop` | `desktop__clipboard_read` | `read` | `medium` | `private_data` | Evet | Evet | Evet |
| `desktop` | `desktop__clipboard_write` | `write` | `medium` | `private_data`, `side_effect="local"` | Evet | Evet | Evet |
| `desktop` | `desktop__volume_get` | `read` | `low` | — | Evet | Evet | Evet |
| `desktop` | `desktop__volume_set` | `write` | `low` | `side_effect="system"` | Evet | Evet | Evet |
| `desktop` | `desktop__media_control` | `write` | `low` | `side_effect="system"` | Evet | Evet | Evet |
| `desktop` | `desktop__notify` | `write` | `low` | `side_effect="local"` | Evet | Evet | Evet |

</details>

---

## CLI Komutları ve Harici MCP Eklentileri

```bash
# Yapılandırma dosyası ve JSON çıktısıyla tanılama
kyros-mcp --config examples/kyros-mcp.example.toml doctor --json

# OpenAI / Gemma / llama-server veya Anthropic araç şeması ihracı
kyros-mcp list --format openai
kyros-mcp list --format anthropic

# Açık kök kilidiyle (isteğe bağlı yazma + değişiklik günlüğü ile) çalışma alanı araçları
kyros-mcp call workspace__list_tree --workspace . --args '{"path": ".", "max_depth": 2}'
kyros-mcp call workspace__write_file --workspace /tmp/demo --writable --ledger-file /tmp/ledger.json \
  --args '{"path": "hello.txt", "content": "merhaba"}'

# Onay gerektiren çağrı
kyros-mcp call desktop__open_url --args '{"url": "https://example.com"}' --confirm

# Herhangi bir dahili sunucuyu bağımsız stdio MCP olarak sunma
kyros-mcp serve workspace --workspace /proje/yolu --writable
```

### Harici 3. Parti MCP Sunucuları Ekleme

`HubConfig` hem `kyros-mcp.toml` ([examples/kyros-mcp.example.toml](examples/kyros-mcp.example.toml)) hem de Claude/Cursor uyumlu `mcp_servers.json` ([examples/mcp_servers.example.json](examples/mcp_servers.example.json)) biçimini destekler. Harici sunucular `permissions.allow_external_servers = true` olmadan açılmaz; tüm araçları `<sunucu_adı>__<araç_adı>` ad uzayında boyut sınırı, zaman aşımı, iptal ve sır maskeleme filtresinden geçer.

### Claude Desktop, Cursor veya Antigravity Bağlantısı

```json
{
  "mcpServers": {
    "kyros-system": {
      "command": "kyros-mcp",
      "args": ["serve", "system"]
    },
    "kyros-workspace": {
      "command": "kyros-mcp",
      "args": ["serve", "workspace", "--workspace", "/proje/yolu"]
    }
  }
}
```

---

## Proje Yapısı

```text
kyros-mcp/
├── src/kyros_mcp/
│   ├── core/        # Sözleşmeler (ToolOutcome, Evidence, ExecutionContext), şemalar, audit log
│   ├── security/    # RBAC PolicyEngine, tek kullanımlık ConfirmationManager, wire doğrulama, workspace_guard
│   ├── hub/         # HubConfig (TOML/JSON), taşımalar (in-process/stdio/http), McpHub
│   ├── servers/     # Modüler dahili sunucular: system, workspace, web, desktop
│   ├── backends/    # Çapraz platform masaüstü adaptörleri (linux, windows, macos) + fonetik eşleştirici
│   └── cli.py       # doctor, list, call, serve (bağımsız stdio sunucu)
├── tests/           # 115 izole + canlı stdio alt-süreç testi
├── examples/        # agent_loop.py, kyros-mcp.example.toml, mcp_servers.example.json
├── ARCHITECTURE.md  # Güven sınırları, diyagramlar ve eklenti geliştirme rehberi
└── .github/         # Linux / Windows / macOS CI matrisi (pytest + ruff + mypy)
```

---

## Geliştirme ve Lisans

```bash
uv run pytest -v
uv run ruff check src tests examples
uv run mypy src examples/agent_loop.py
```

[MIT Lisansı](LICENSE) altında yayımlanmıştır. Ayrıntılar için [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md) ve [CONTRIBUTING.md](CONTRIBUTING.md) dosyalarına bakın.
