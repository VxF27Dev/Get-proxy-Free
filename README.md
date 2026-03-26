# 🚀 Get-proxy-Free

Tool Go tự động **scrape + check proxy (HTTPS / SOCKS4 / SOCKS5)** từ hàng trăm nguồn và lọc proxy live theo thời gian thực.

## ✨ Features

* 🔎 Scrape proxy từ 200+ API sources
* ⚡ Check proxy đa luồng (multi-thread)
* 🌐 Hỗ trợ:

  * HTTPS
  * SOCKS4
  * SOCKS5
* 🧠 Auto dedup (loại trùng)
* 📁 Save realtime proxy live vào file
* 📤 Gửi kết quả qua Telegram (optional)
* 🔁 Auto run theo interval

## ⚙️ Cấu hình

Tạo file `config.json`:

```json
{
  "telegram": {
    "bot_token": "YOUR_BOT_TOKEN",
    "chat_id": "YOUR_CHAT_ID"
  },
  "settings": {
    "threads": 500,
    "timeout": 8,
    "send_interval_hours": 2,
    "protocols": ["HTTPS", "SOCKS4", "SOCKS5"]
  }
}
```

## ▶️ Cách chạy

### Run trực tiếp

```bash
go run main.go
```

### Build exe

```bash
go build -o proxy.exe
```

## 📂 Output

* `SCRAPED_PROXIES_*.txt` → proxy raw
* `results/HTTPS_LIVE_*.txt`
* `results/SOCKS4_LIVE_*.txt`
* `results/SOCKS5_LIVE_*.txt`

## 📊 Cách hoạt động

1. Scrape proxy từ nhiều nguồn
2. Lọc IP:PORT hợp lệ
3. Check proxy theo protocol
4. Ghi realtime proxy live vào file
5. (Optional) Gửi Telegram

## ⚠️ Lưu ý

* Proxy free có thể die nhanh
* Không đảm bảo ổn định 100%
* Nên dùng cho mục đích research / testing

## ❤️ Credit

* Golang
* Public proxy APIs

---
