# Gateway หน้างาน

โปรแกรม Python เล็ก ๆ ที่รันบนคอมพิวเตอร์ในวงแลนเดียวกับอินเวอร์เตอร์ (เช่น Raspberry Pi)
อ่านค่าผ่าน Modbus TCP **แบบอ่านอย่างเดียว** (function code 3/4 เท่านั้น โปรแกรมไม่มีคำสั่งเขียนเลย)
เก็บไว้ในเครื่องก่อน แล้วส่งขึ้นเซิร์ฟเวอร์ทาง HTTPS ถ้าเน็ตหลุดจะเก็บไว้ได้ 7 วันแล้วส่งย้อนหลังให้เอง

## ติดตั้ง

```bash
sudo useradd -r -s /usr/sbin/nologin cosmo
sudo mkdir -p /opt/cosmo-gateway /etc/cosmo /var/lib/cosmo && sudo chown cosmo /var/lib/cosmo
sudo cp cosmo_gateway.py requirements.txt /opt/cosmo-gateway/
cd /opt/cosmo-gateway && sudo python3 -m venv venv && sudo venv/bin/pip install -r requirements.txt
sudo cp config.example.json /etc/cosmo/config.json   # แก้ server, IP อินเวอร์เตอร์ และแผนที่ register
# token จากหน้า บัญชี → Gateway ของไซต์ (แสดงครั้งเดียว)
sudo sh -c 'umask 077; cat > /etc/cosmo/token' && sudo chown cosmo /etc/cosmo/token && sudo chmod 600 /etc/cosmo/token
sudo cp cosmo-gateway.service /etc/systemd/system/ && sudo systemctl enable --now cosmo-gateway
```

ทดสอบการเชื่อมต่อโดยไม่ต้องมีอินเวอร์เตอร์: `python3 cosmo_gateway.py -c config.json --simulate --once`

## แผนที่ register

ตัวอย่างใน `config.example.json` เป็นรูปแบบเท่านั้น ที่อยู่ register ต่างกันทุกยี่ห้อและรุ่น
ให้ดูจากเอกสาร Modbus ของอินเวอร์เตอร์/มิเตอร์ที่ใช้ แต่ละค่ามี `fc` (3 หรือ 4), `address`, `words` (1 หรือ 2),
`signed`, `word_order` และ `scale` (คูณให้เป็น kW หรือ %) ค่าที่ส่งได้: `pv_kw`, `load_kw`, `grid_kw` (บวก = ซื้อไฟ), `soc`, `irr`

## ความปลอดภัย

- เชื่อมต่อออกอย่างเดียว ไม่ต้องเปิดพอร์ตหรือ port-forward ที่เราเตอร์
- ควรแยกอินเวอร์เตอร์และ gateway ไว้ใน VLAN/วงแลนของอุปกรณ์ ไม่ปนกับ Wi‑Fi ลูกค้า
- token เก็บในไฟล์ที่อ่านได้เฉพาะผู้ใช้ `cosmo` (โปรแกรมไม่ยอมทำงานถ้าสิทธิ์ไฟล์กว้างเกิน)
- ถ้าเครื่องหาย ให้กด "เพิกถอน" token ในหน้าเว็บ แล้วสร้างใหม่
