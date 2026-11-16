# PPC Proposal

## Architecture

- Python + (Faker) 產生假客戶資料
- SQLite email資料庫
- Python + (SMTP) 寫釣魚郵件
- Mailpit 攔截email
- Python 分析資料外泄
- Streamlit 即時展示分析結果與警報

### 假客戶資料

提供不同欄位，用Faker產生，再存到SQLite做比對

- 客戶名字
- 註冊日期
- email 用一些現實的mail
- 電話？
- 地址？

### Phishing

假設攻擊者已經取得資料，用python寫信

```
import smtplib
from email.message import EmailMessage

msg = EmailMessage()
msg["From"] = "sender@example.test"
msg["To"] = "customer@example.test"
msg["Subject"] = "Order notification"
msg.set_content("This is a test email.")

with smtplib.SMTP("localhost", 1025) as smtp:
    smtp.send_message(msg)

print("Email sent!")
```

### Mailpit

- 架mailpit
```
docker run -d \
  --name mailpit \
  -p 127.0.0.1:8025:8025 \
  -p 127.0.0.1:1025:1025 \
  axllent/mailpit

# 8025 網頁
# 1025 接收端
```

- 收信，可能需要改以下，看要是即時收信
```
import requests

response = requests.get(
    "http://localhost:8025/api/v1/messages"
)

messages = response.json()

print(messages)
```

### Streamlit + 分析

把mailpit收到的信做分析

- 檢查誰傳的（非電商發送的郵件）
- 看註冊日期，知道是何時外泄
- 看郵件是哪來的？
- 看信件格式

分析結果，丟到streamlit給各電商看

- 看是哪一家電商+炸了
- 回報泄漏日期
- 回報詐騙手法


# Other

若誘餌電子郵件集中使用特定自訂網域，攻擊者可能透過網域特徵辨識並排除誘餌，導致漏報。未來可評估採用主流電子郵件服務商的專用帳號，或透過服務商合作提高誘餌與真實顧客資料的相似度，以降低被辨識的風險。