# kyros-mcp

Python 3.12+ için çapraz platform (Linux, Windows, macOS) MCP sunucu yöneticisi, fail-closed politika ağ geçidi ve modüler araç paketi.

[English Documentation (README.md)](README.md) · [Mimari ve Güvenlik (ARCHITECTURE.md)](ARCHITECTURE.md)

## Özellikler

- **Evrensel `McpHub`**: Dahili (in-process) sunucuları ve harici `stdio` / `streamable-http` MCP sunucularını tek bir katalog ve yürütme ağ geçidi arkasında birleştirir.
- **Fail-Closed Politika Ağ Geçidi**: Güvenilir ana makine tarafındaki `ExecutionContext` üzerinden yetenek bazlı erişim kontrolü (`allow_write`, `allow_network`, `allow_private_data`, `allow_external_servers`, `max_risk`, `denied_tools`, `allowed_servers`) uygular.
- **Tek Kullanımlık Onay Jetonları**: Yüksek riskli veya onay gerektiren araçlar için `session_id`, `operation_id`, `tool_name`, `arguments_sha256` ve sunucu parmak izine bağlı kriptografik onay doğrulaması yapar.
- **25 Çapraz Platform Dahili Araç**: Katı Pydantic v2 (`extra="forbid"`) şemaları ve doğrulanmış `Evidence` çıktıları sunan `system`, `workspace`, `web` ve `desktop` sunucuları içerir.
- **LLM ve MCP İstemcileriyle Uyumlu**: OpenAI / Gemma / `llama-server` ve Anthropic araç şemalarını dışa aktarır veya `kyros-mcp serve` ile `stdio` üzerinden doğrudan MCP sunucusu olarak çalışır.
- **Gizli Bilgi Maskeleyen Denetim Günlüğü**: API anahtarlarını, Bearer jetonlarını, PEM anahtarlarını ve URL kimlik bilgilerini otomatik olarak sansürleyen bellek içi halka tampon ve sink mimarisi sunar.

## Hızlı Başlangıç

```bash
git clone <repo-url>
cd kyros-mcp
uv sync --group dev

# Ortamı, yapılandırılmış sunucuları ve masaüstü arka uçlarını kontrol et
uv run kyros-mcp doctor

# Keşfedilen araçları listele (table, openai, anthropic veya json)
uv run kyros-mcp list --format table

# Salt okunur bir araç çalıştır
uv run kyros-mcp call system__get_cpu_memory

# Claude Desktop / Cursor / Antigravity için stdio MCP sunucusu başlat
uv run kyros-mcp serve system
```

## 3 Satırda Python Kullanımı

```python
import asyncio
from kyros_mcp import HubConfig, McpHub

async def main() -> None:
    async with McpHub.from_config(HubConfig()) as hub:
        tools = await hub.list_openai_tools()
        outcome = await hub.call_tool("system__get_cpu_memory", {})
        print(len(tools), outcome.status, outcome.data)

asyncio.run(main())
```

OpenAI uyumlu (`llama-server` / Gemma 4 / OpenAI API) bir LLM ve ses modülüyle onay akışını ve doğrulanmış `Evidence` çıktılarını gösteren tam entegrasyon örneği için [examples/agent_loop.py](examples/agent_loop.py) dosyasına bakın.

## Dahili Modüler Sunucu Matrisi (25 Araç)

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

Linux ortamında isteğe bağlı bir masaüstü yardımcı programı (ör. `wl-paste`, `playerctl`, `notify-send`) kurulu değilse `desktop` araçları çökmeden `supported=False` / `unsupported` durumunu döner.

## CLI Komutları

```bash
# Yapılandırma dosyası ve JSON çıktısı ile sistem tanılaması
kyros-mcp --config examples/kyros-mcp.example.toml doctor --json

# OpenAI / Gemma / llama-server veya Anthropic biçiminde araç şemalarını al
kyros-mcp list --format openai
kyros-mcp list --format anthropic

# Çalışma alanı sınırı (root jail) ve onay akışıyla araç çalıştır
kyros-mcp call workspace__list_tree --workspace . --args '{"path": ".", "max_depth": 2}'
kyros-mcp call desktop__open_url --args '{"url": "https://example.com"}' --confirm

# Bağımsız stdio MCP sunucusu başlat
kyros-mcp serve workspace --workspace /proje/yolu --writable
```

## Harici 3. Parti MCP Sunucuları Ekleme

`HubConfig`, hem `kyros-mcp.toml` (`HubConfig.from_toml`) hem de Claude/Cursor uyumlu `mcp_servers.json` (`HubConfig.from_mcp_json`) dosyalarını doğrudan yükleyebilir:

- TOML şablonu: [examples/kyros-mcp.example.toml](examples/kyros-mcp.example.toml)
- JSON şablonu: [examples/mcp_servers.example.json](examples/mcp_servers.example.json)

Harici sunucular varsayılan olarak kapalıdır (`permissions.allow_external_servers = false`). `StdioServerConnection` veya `HttpServerConnection` (yalnızca `https://` veya loopback `http://`, yönlendirmeler varsayılan olarak engelli) üzerinden bağlanırlar; araçları otomatik olarak `<sunucu_adı>__<araç_adı>` biçiminde adlandırılır ve boyut sınırlı `ToolOutcome` çıktısına dönüştürülür.

## Claude Desktop, Cursor veya Antigravity Bağlantısı

MCP istemcinizin yapılandırmasına `kyros-mcp serve <sunucu>` komutunu ekleyin:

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

## Güvenlik Modeli Özeti

1. **Varsayılan Kapalı İzinler (Default-Deny)**: `Permissions()` başlangıçta `allow_write=False`, `allow_network=False`, `allow_private_data=False` ve `allow_external_servers=False` değerleriyle başlar.
2. **Güvenilir `ExecutionContext`**: Oturum kimliği, işlem kimliği, çağıran bilgisi ve onay durumu yalnızca ana makine tarafından oluşturulur; model argümanlarından asla kabul edilmez.
3. **Tek Kullanımlık Onay Protokolü**: Yüksek riskli veya `requires_confirmation=True` işaretli araçlar geçerli `confirmation_id` olmadan çağrıldığında `status="confirmation_required"` ve tam argüman özetine (SHA-256) bağlı tek kullanımlık bir jeton döner.
4. **Root Jail ve SSRF Koruması**: `workspace` araçları açık bir ana makine izni (`WorkspaceGrant`) gerektirir ve her dosya yolu ile sembolik bağ hedefini kök dizin içinde doğrular; `web` araçları ilk istekte ve tüm HTTP yönlendirmelerinde özel/yerel IP'leri (`169.254.169.254`, `127.0.0.1`, `[::1]`, `::ffff:127.0.0.1`) engeller.
5. **Fail-Closed Çıktı Doğrulaması**: Yan etkili dahili araçlar `effect_state="verified"` ve en az bir `Evidence(verified=True)` üretmek zorundadır; bozuk yanıtlar, kontrol alanı sızdırma girişimleri veya boyut aşımı `retryable=False` ile reddedilir.

Ayrıntılı mimari diyagramları ve eklenti geliştirme rehberi için [ARCHITECTURE.md](ARCHITECTURE.md) dosyasına bakın.
