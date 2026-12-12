# GOST Panel — پنل مدیریت WireGuard برای اوبونتو

**پنل وایرگارد Gost برای Ubuntu Server 22.04 و 24.04**؛ یک پنل متن‌باز و خودمیزبان برای نصب تازه، ساخت کانفیگ و QR، مدیریت حجم و تاریخ انقضا، و به‌روزرسانی از داخل پنل.

راهنما: [شروع نصب](#install) · [راهنمای فارسی نصب پنل وایرگارد](#راهنمای-فارسی)


A self-hosted WireGuard server and management panel for a **fresh Ubuntu Server 22.04/24.04**. The installer detects the server's public IPv4, creates a dedicated WireGuard interface, installs the quota/expiry manager and panel, generates a unique admin password, and saves the login details privately on the server.


This is a single-server VPN appliance. It is not the 3x-ui/Sanaei panel and does not migrate or manage existing customers, tunnels, databases, keys, or routes. The installer deliberately refuses to run when it detects an existing WireGuard interface or GOST WireGuard state. Use a new server.


## Install


Clone the public repository:


```sh
git clone https://github.com/hoomaneho/gost-panel.git gost-panel
cd gost-panel
sudo bash install.sh
```


The installer checks Ubuntu version, detects public IPv4 and outbound network interface, asks for the WireGuard UDP port, then requires typing `INSTALL`. It creates a new dedicated interface named `wg-gost` and enables IPv4 forwarding/NAT for this fresh host. The management panel listens on the detected public IPv4 over HTTPS at port 9444.


At completion, credentials are stored in `/root/gost-wg-panel-access.txt` with root-only permissions. The installer detects the public IPv4 and provides a direct HTTPS login URL on port 9444. It creates a self-signed certificate for that IP; browsers show an initial certificate warning. Compare the certificate fingerprint shown by the browser with the value in the root-only access file before proceeding. Allow TCP 9444 and the chosen WireGuard UDP port in the provider firewall/security group. A domain and trusted certificate can be configured later through a separately managed HTTPS reverse proxy.


## Updates


The panel checks the repository's `VERSION` periodically. When a newer version is available, it displays an update notice with an **Install update** button. The button downloads the latest default branch from the same GitHub repository, makes a private latest pre-update archive at `/root/gost-wg-panel-backups/latest.tar.gz`, updates the panel and its management adapter, and restarts the quota manager and web panel. It does **not** restart the WireGuard interface. Admins can also check from the top bar.


Only publish reviewed changes and update `VERSION` for every release. Keep a short release note in `CHANGELOG.md`. The update source is learned from the GitHub clone used during installation; if the repository has no origin URL, the updater will report that updates are not configured.


## What the installer configures


- One `wg-gost` WireGuard interface with a detected public IPv4 endpoint and a selected UDP port.
- Per-client configuration and QR delivery.
- Per-client data quota, expiration and enable/disable management.
- A dedicated nftables quota table and IPv4 NAT/forwarding rules for the new interface.
- A public-HTTPS web panel, generated admin password, CSRF protection, session rate limiting, and a narrow privileged adapter.
- A one-click software update action inside the authenticated panel.


The package is IPv4-egress focused. Review `install.sh` and provider firewall settings before use. It must not be run on an existing production VPN server.


## Requirements


- Fresh Ubuntu Server 22.04 or 24.04, root/sudo access, and working package/network access.
- Public IPv4 and a provider firewall/security group where the selected WireGuard UDP port can be allowed.
- GitHub repository access for the update button.
- SSH access to the server for panel administration.


## Security and privacy


- No default admin password, server address, private key, customer data, or production backup is included in this repository.
- Client private keys/configurations stay on the installed server.
- The panel listens on the public IP over HTTPS with a self-signed certificate. Verify its SHA-256 fingerprint on first access; do not ignore a mismatch. For a trusted browser connection, replace it with a certificate from a domain-based HTTPS reverse proxy.
- The updater trusts the configured GitHub repository. Protect repository ownership and review changes before publishing.
- The project is distributed under the MIT License; see `LICENSE` for the terms.


## Repository files


- `install.sh`: fresh-server installer; never run it against an existing server.
- `update.sh`: server-side updater used by the panel.
- `app/`: browser UI and authenticated web service.
- `adapter/`: quota manager, WireGuard client creator, name rules, and the privileged bridge.
- `VERSION`, `CHANGELOG.md`: installed version and human-readable release history.



## راهنمای فارسی

### معرفی

پنل Gost برنامه‌ای مستقل برای راه‌اندازی و مدیریت WireGuard روی یک سرور Ubuntu تازه است. نصب‌کننده IP عمومی سرور را تشخیص می‌دهد، رابط WireGuard با نام `wg-gost` را می‌سازد و پنل وب، ساخت کانفیگ و QR، محدودیت حجم، زمان انقضا و فعال یا غیرفعال‌کردن کاربران را نصب می‌کند.

این پروژه یک پنل مستقل تک‌سروری است و جایگزین پنل‌های Sanaei یا 3x-ui نیست. اطلاعات مشتریان یا مسیرهای سرورهای موجود را منتقل نمی‌کند. روی سرور تولیدی یا سروری که WireGuard دارد اجرا نکنید؛ نصب‌کننده در صورت شناسایی سرویس WireGuard موجود، ادامه نمی‌دهد.

### پیش‌نیازها

- Ubuntu Server نسخهٔ 22.04 یا 24.04، دسترسی root یا sudo و اینترنت برای دریافت بسته‌ها.
- IP عمومی IPv4.
- امکان بازکردن پورت UDP انتخابی WireGuard و پورت TCP `9444` در فایروال سرور و فایروال ارائه‌دهنده.

### نصب

```sh
git clone https://github.com/hoomaneho/gost-panel.git gost-panel
cd gost-panel
sudo bash install.sh
```

در نصب، پورت UDP را وارد کنید و برای تأیید عبارت `INSTALL` را بنویسید. نصب‌کننده IP عمومی و کارت شبکهٔ خروجی را تشخیص می‌دهد، رابط `wg-gost` و قوانین NAT را می‌سازد و رمز مدیریتی یکتا تولید می‌کند.

### ورود به پنل

آدرس ورود در پایان نصب به شکل `https://IP-SERVER:9444/` نمایش داده می‌شود. نام کاربری `admin` است. رمز، لینک ورود، endpoint وایرگارد و اثرانگشت گواهی در فایل `/root/gost-wg-panel-access.txt` ذخیره می‌شوند؛ فقط root می‌تواند آن را بخواند.

گواهی HTTPS خودامضاست، بنابراین مرورگر در اولین ورود هشدار می‌دهد. اثرانگشت SHA-256 مرورگر را با مقدار فایل روی سرور مقایسه کنید و فقط در صورت تطبیق ادامه دهید. برای اتصال بدون هشدار می‌توان بعداً دامنه و گواهی معتبر را با reverse proxy جداگانه تنظیم کرد.

### به‌روزرسانی

پنل نسخهٔ مخزن GitHub را دوره‌ای بررسی می‌کند. با افزایش شمارهٔ `VERSION` و ثبت شرح تغییر در `CHANGELOG.md` روی شاخهٔ اصلی، اعلان به‌روزرسانی و دکمهٔ نصب در پنل ظاهر می‌شود. پیش از به‌روزرسانی، فایل‌های پنل و وضعیت مدیریتی در مسیر خصوصی `/root/gost-wg-panel-backups/latest.tar.gz` پشتیبان‌گیری می‌شوند. به‌روزرسانی پنل وب و مدیر حجم را راه‌اندازی مجدد می‌کند، ولی رابط WireGuard را راه‌اندازی مجدد نمی‌کند.

### حریم خصوصی

کلیدهای خصوصی و کانفیگ مشتریان روی همان سروری می‌مانند که پنل روی آن نصب شده است. مخزن عمومی شامل رمز پیش‌فرض، کلید مشتریان یا پایگاه دادهٔ عملیاتی نیست. نسخهٔ فعلی فقط یک سرور مستقل را مدیریت می‌کند.
