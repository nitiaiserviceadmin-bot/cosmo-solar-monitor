# ความปลอดภัย

## แจ้งช่องโหว่

กรุณาแจ้งผ่าน GitHub → แท็บ Security → "Report a vulnerability" (private) อย่าเปิด issue สาธารณะ

## มาตรการที่มีในโค้ด

| ส่วน | มาตรการ |
|---|---|
| เข้าสู่ระบบ | argon2id, รหัสผ่านอย่างน้อย 12 ตัว, ล็อกบัญชี 15 นาทีหลังผิด 10 ครั้ง, จำกัดความถี่ต่อ IP, ข้อความผิดพลาดเหมือนกันทั้งอีเมลผิดและรหัสผิด |
| ยืนยัน 2 ขั้น | TOTP บังคับสำหรับเจ้าของ/ช่าง, secret เข้ารหัส AES-256-GCM ในฐานข้อมูล |
| Session | cookie HttpOnly + Secure + SameSite=Strict, เก็บเฉพาะ hash ในฐานข้อมูล, หมดอายุ 12 ชม., ปิดบัญชีหรือเปลี่ยนสิทธิ์แล้วออกจากระบบทันที |
| CSRF | ต้องเป็น JSON และ Origin ตรงกับโดเมนของระบบ |
| สิทธิ์ | ตรวจบทบาทที่ API และแยกข้อมูลองค์กรด้วย PostgreSQL Row Level Security, API ต่อฐานข้อมูลด้วยบัญชีที่ไม่มีสิทธิ์เกินจำเป็น |
| Gateway | token แยกต่อเครื่อง (เก็บเป็น hash, เพิกถอนได้), Modbus อ่านอย่างเดียว, HTTPS ขาออกเท่านั้น, ตรวจค่าที่เป็นไปไม่ได้ |
| LINE | ตรวจลายเซ็น webhook, เชื่อมบัญชีด้วยรหัสใช้ครั้งเดียวอายุ 10 นาที |
| หน้าเว็บ | CSP แบบเข้ม (สคริปต์ inline อนุญาตด้วย hash เท่านั้น), ห้ามฝังใน iframe, HSTS, no-referrer |
| ตรวจสอบย้อนหลัง | audit log แก้ไขไม่ได้ เก็บ 1 ปี |
| Repo | CI รันเทสต์ทุก PR, Dependabot, GitHub Actions ปักหมุดด้วย commit SHA |

## สิ่งที่เจ้าของ repo ควรเปิดเอง (Settings)

- Code security → Secret scanning และ Push protection
- Branches → ป้องกัน `main`: ต้องผ่าน CI และมีคนรีวิวก่อน merge
- Private vulnerability reporting
