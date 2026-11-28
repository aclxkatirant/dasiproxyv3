# dasiiproxy v2

node.js ile yazılmış basit bir reverse proxy. aynı sunucuda çalışan birden fazla siteyi (domain başına bir port) tek yerden yönetmek için yapıldı. üstüne rate limit, ip yasaklama, mini firewall ve bir yönetim paneli de ekli.

cloudflare arkasında çalışacak şekilde tasarlandı. bunu aşağıda ayrıca yazdım, kurmadan önce bir göz at.

## ne yapıyor

- gelen isteğe bakıp domaine göre doğru porta yönlendiriyor (`vhosts.json`)
- websocket (wss) destekliyor
- `vhosts.json` değişince restart gerekmeden yeni domainleri tanıyor
- ip başına dakikada 120 istek sınırı var, çok aşırıya kaçan ip otomatik kara listeye giriyor
- zararlı url'leri (`../`, `.env`, `union select`, `<script>` gibi) engelliyor
- sadece GET, POST, HEAD ve OPTIONS isteklerine izin veriyor
- user-agent'ı boş ya da çok kısa olanları engelliyor
- ip adresi ile direkt erişimi engelliyor
- güvenlik başlıkları ekliyor (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`)
- ai botlarını engelleyebiliyor (istersen açıyorsun)
- arkadaki site kapalıysa ya da hata verirse hazır hata sayfalarını gösteriyor (`staticPages/`)
- site çökünce discord'a bildirim atabiliyor
- istersen erişim loglarını gün gün dosyaya yazıyor
- web üzerinden yönetim paneli var

## başlamadan önce

- node.js lazım (18 ya da üstü olsun)
- sunucuda 80 ve 8081 portları boş olmalı
- **siteler cloudflare üzerinden gelmeli.** proxy, `cf-ray` başlığı olmayan her isteği 403 ile reddediyor. yani cloudflare'siz direkt denersen hiçbir şey açılmaz.

## kurulum

### linux

terminali açıp şunu çalıştır:

```bash
curl -sL https://raw.githubusercontent.com/d4s1337/dasiproxy/main/install.sh | bash
```

script sırayla node.js kontrolü yapıyor, pm2 yoksa kuruyor, projeyi `/opt/dasiiproxy` klasörüne indiriyor, `npm install` yapıyor, ayar sihirbazını çalıştırıyor ve pm2 ile başlatıyor.

dikkat: o klasör zaten varsa içini silip baştan kuruyor.

### windows

powershell'i **yönetici olarak** aç ve şunu gir:

```powershell
powershell -c "irm https://raw.githubusercontent.com/d4s1337/dasiproxy/main/install.ps1 | iex"
```

aynı adımları yapıyor, tek fark `C:\dasiiproxy` klasörüne kuruyor.

### elle kurulum

script kullanmak istemezsen:

```bash
git clone https://github.com/mcnkc/dasiproxy
cd dasiproxy
npm install
node setup.js
node server.js
```

`setup.js` sana birkaç soru soruyor (loglar, ai botları, dashboard şifresi, whitelist, discord webhook gibi) ve cevaplara göre `config.json` dosyasını hazırlıyor. sonradan istersen dosyayı elle de düzenleyebilirsin.

## domain ekleme

iki yolu var.

**1. dosyadan:** `vhosts.json` içine domain ve port yaz:

```json
{
    "site1.com": "3000",
    "site2.com": "3001"
}
```

`hotDomainDetect` açıksa kaydedince hemen geçerli oluyor, restart gerekmiyor.

**2. panelden:** "ağ & rotalar" sekmesinden domain ve port girip ekleyebilirsin.

bir domaine port yerine `maintenance` yazarsan o site bakım sayfası gösterir.

cloudflare entegrasyonunu açtıysan (aşağıda anlattım) panelden domain eklediğinde dns kaydı da otomatik oluşuyor.

## yönetim paneli

adres: `http://sunucu-ip:8081`

giriş için `config.json` içindeki `dashboardPassword` şifresi lazım. kurulumda sihirbaz bunu soruyor. boş bırakırsan giriş yapılamaz, o yüzden mutlaka bir şifre belirle.

panelde şu sekmeler var:

- genel bakış (uptime, ram, cpu, toplam istek, ortalama yanıt süresi, engellenen ai botu sayısı)
- ağ & rotalar (domain ekleme / silme)
- güvenlik & özellikler (kara liste, whitelist)
- sessions & api (ziyaretçi sessionları, ip banlama / ban kaldırma)
- sistem logları
- yapılandırma (ayarları panelden değiştirme)

eski tasarımı görmek istersen `/classic` adresine gidebilirsin.

## ayarlar (config.json)

| ayar | ne işe yarıyor |
|---|---|
| `hotDomainDetect` | `vhosts.json`, `blacklist.json` ve `config.json` değişince restartsız yükler |
| `enableAccessLogs` | erişim loglarını `logs/access-YYYY-AA-GG.log` dosyasına yazar |
| `dashboardPassword` | panel şifresi |
| `blockAIBots` | ai botlarını engeller (aşağıdaki nota bak) |
| `preferDefaultStaticPages` | açıksa hata durumlarında kendi `staticPages` sayfalarını gösterir, kapalıysa arkadaki sitenin kendi hata sayfası geçer |
| `maintenanceMode` | açıkken whitelist dışındaki herkes 503 görür |
| `ipWhitelist` | rate limit, kara liste ve bakım modundan muaf ip'ler |
| `discordWebhook` | site çökünce uyarı atılacak webhook (aynı domain için 5 dakikada bir) |
| `serverPublicIp` | sunucunun public ip'si, boşsa açılışta kendisi buluyor |
| `enableCloudflare` | açıksa panelden eklenen domain için cloudflare'de dns kaydı oluşturur |
| `cfApiToken`, `cfZoneId` | cloudflare api bilgilerin |
| `enableDpSessionApi` | session ban api'sini açar |
| `dpSessionApiDomain`, `dpSessionApiKey` | api'nin çalışacağı domain ve yetki anahtarı |
| `enablePriorityByTraffic` | öncelikli site sistemi (aşağıdaki nota bak) |

## session sistemi

her ziyaretçiye ip, user-agent ve dil bilgisinden bir parmak izi çıkarıp ona özel bir session id (uuid) veriyor. erişim loglarında bu id yazıyor, böylece bir kullanıcının hareketlerini takip edip tek seferde banlayabiliyorsun. kayıtlar `dpsessions.json` dosyasında tutuluyor.

`enableDpSessionApi` açıksa, ayarladığın domain üzerinden panele girmeden de ban atabilirsin:

```
/dpsession/api/?ban=SESSION_ID&auth=API_KEY
/dpsession/api/?unban=SESSION_ID&auth=API_KEY
```

## dosyalar

- `server.js`: proxy ve panel api'si burada
- `setup.js`: ilk kurulum sihirbazı
- `config.json`: ayarlar
- `vhosts.json`: domain ve port listesi
- `blacklist.json`: yasaklı ip'ler
- `dpsessions.json`: ziyaretçi sessionları
- `visit_stats.json`, `priority_sites.json`: ziyaret sayıları ve öncelikli site listesi
- `dashboard.html`, `dashboard2.html`: yönetim paneli (yeni ve klasik)
- `staticPages/`: 400, 401, 403, 404, 429, 500, 502, 503, 504 ve 505 hata sayfaları
- `install.sh`, `install.ps1`: linux ve windows kurulum scriptleri

## bilmen gerekenler

- **ai bot engeli geniş tutulmuş.** `blockAIBots` açılınca claude, gptbot, perplexity gibilerin yanında googlebot ve bingbot da engelleniyor. yani arama motorları da siteni göremez. seo önemliyse kapalı bırak.
- **PUT, DELETE, PATCH çalışmaz.** sadece GET, POST, HEAD ve OPTIONS geçiyor. bu metotları kullanan bir api'n varsa proxy engeller.
- **iframe içinde açılmaz.** `X-Frame-Options: DENY` ekleniyor.
- **öncelikli site sistemi şu an tam çalışmıyor.** ziyaret sayıları tutuluyor ama yoğun trafik algılama ve aylık değerlendirme kısmı koda bağlı değil, o yüzden `enablePriorityByTraffic` pratikte bir şey değiştirmiyor.
- **rate limit sabit.** `config.json` içindeki `rateLimit` ayarı koda bağlı değil, limit 120 istek / dakika olarak `server.js` içinde yazılı. bir ip dakikada 600 isteği geçerse otomatik kara listeye giriyor.
- **panel http üzerinden açılıyor.** 8081 portu şifreli ama https yok. panele sadece güvendiğin bir ağdan gir ya da portu güvenlik duvarından kısıtla.

## lisans

Apache-2.0
