# เซิร์ฟเวอร์ Cosmo Solar Monitor

Node.js 22 + Express 5 + PostgreSQL 16 ทำหน้าที่
- เข้าสู่ระบบด้วยอีเมล/รหัสผ่าน (argon2) + ยืนยัน 2 ขั้นด้วยแอพ Authenticator (บังคับสำหรับเจ้าของและช่าง)
- สิทธิ์ 4 แบบ: เจ้าของระบบ, ช่างติดตั้ง (เห็นเฉพาะไซต์ที่ได้รับมอบหมาย), ผู้ดูแลของลูกค้า, ผู้ดูข้อมูล
- แยกข้อมูลลูกค้าแต่ละรายด้วย Row Level Security ในฐานข้อมูล ถึงโค้ดฝั่ง API ผิดพลาดก็ไม่เห็นข้อมูลข้ามองค์กร
- รับข้อมูลจาก gateway ด้วย token ของแต่ละเครื่อง ตรวจค่าที่เป็นไปไม่ได้ และจำกัดความถี่
- แจ้งเตือนทาง LINE Messaging API (gateway เงียบ, แบตต่ำ, ดึงไฟเกิน, PR ต่ำ)
- บันทึกการใช้งาน (audit log) ทุกการเข้าสู่ระบบและการเปลี่ยนสิทธิ์ เก็บ 1 ปี, ข้อมูลการผลิตเก็บ 2 ปี

## ทดสอบบนเครื่อง

ต้องมี Node 22 และ PostgreSQL 16

```bash
cd server
npm ci
# ฐานข้อมูลทดสอบที่ทิ้งได้ ผู้ใช้เป็นเจ้าของฐานข้อมูล
TEST_DATABASE_URL=postgres://cosmo_owner:รหัส@localhost/cosmo_test npm test
```

## ติดตั้งใช้งานจริง

1. **ฐานข้อมูล**: ใช้ PostgreSQL แบบ managed ที่เปิด TLS และสำรองข้อมูลรายวัน (เก็บ 30 วัน)
2. **ตั้งค่าตัวแปร** ตาม [`.env.example`](../.env.example) ในตัวจัดการ secret ของผู้ให้บริการ ห้ามใส่ใน git
   - สร้าง `MFA_ENC_KEY`: `node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"`
3. **สร้างตาราง** และบัญชีที่ API ใช้ต่อฐานข้อมูล:
   ```bash
   MIGRATE_DATABASE_URL=postgres://owner... DB_API_PASSWORD=รหัสยาวสุ่ม npm run migrate
   ```
   API ต้องต่อฐานข้อมูลด้วย `cosmo_api` เท่านั้น (ไม่ใช่ owner หรือ superuser)
4. **รัน** ด้วย Docker: `docker build -f server/Dockerfile .` หรือ `npm start` หลัง reverse proxy ที่มี HTTPS
5. **สร้างบัญชีเจ้าของคนแรก** วิธีใดวิธีหนึ่ง (ระบบบังคับตั้งยืนยัน 2 ขั้นตอนเข้าครั้งแรก)
   - ตั้ง `BOOTSTRAP_OWNER_EMAIL` แล้วรัน `node scripts/bootstrap-owner.js` ก่อน deploy: จะพิมพ์ลิงก์เชิญเจ้าของ (ใช้ครั้งเดียว 72 ชม.) ไว้ใน log
   - หรือจากเทอร์มินัล: `node scripts/create-owner.js you@example.com "ชื่อ"` (ระบบจะถามรหัสผ่าน)
6. เข้าเว็บ → ปุ่ม **บัญชี** → เพิ่มลูกค้า → เพิ่มไซต์ แล้วไปเมนู **เชื่อมต่อ** ซึ่งพาทำทีละขั้น (ปักหมุด, เลือกวิธีส่งข้อมูล, สร้าง token, รอข้อมูลแรก) → เชิญลูกค้า
7. **LINE**: สร้าง Messaging API channel ที่ developers.line.biz ใส่ `LINE_CHANNEL_ACCESS_TOKEN`, `LINE_CHANNEL_SECRET`
   และตั้ง Webhook URL เป็น `https://โดเมนของคุณ/line/webhook` ผู้ใช้กด "ขอรหัสเชื่อม LINE" แล้วส่งรหัสไปที่ OA

## API โดยย่อ

| เส้นทาง | ใช้ทำอะไร |
|---|---|
| `POST /auth/login`, `/auth/mfa/*`, `/auth/logout`, `/auth/password`, `/auth/accept-invite` | เข้าสู่ระบบและบัญชี |
| `GET /api/sites`, `/api/sites/:id/readings`, `/api/sites/:id/daily` | ข้อมูลไซต์ (เห็นเฉพาะที่มีสิทธิ์) |
| `GET /api/overview` | สถานะทุกไซต์สำหรับแผนที่: พิกัด, กำลังผลิตล่าสุด, kWh วันนี้, แจ้งเตือนที่เปิดอยู่, gateway |
| `POST /api/orgs`, `/api/sites`, `/api/sites/:id/devices`, `/api/invites` | จัดการ (ตามบทบาท) |
| `GET /api/alerts`, `PUT /api/alert-settings`, `GET /api/audit` | แจ้งเตือนและบันทึกการใช้งาน |
| `POST /ingest/readings` | gateway ส่งข้อมูล (Bearer token ของเครื่อง) |
| `POST /line/webhook` | LINE (ตรวจลายเซ็น x-line-signature) |
