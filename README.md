# Windows Security Checklist Scanner

### (JSON-Driven | Standalone Lab | Audit & Enforce)

---

## 1. บทนำ (Introduction)

โครงการนี้เป็น **Windows Security Scanner สำหรับการเรียนการสอนและ Lab ด้าน Cybersecurity / OS Security**
โดยออกแบบตามแนวคิด **Policy-as-Code / Security-as-Data**

จุดเด่นของระบบคือการ **แยก “Engine” ออกจาก “Security Checklist” อย่างชัดเจน**

* 🔧 **Engine** → Python (`scanner.py`)
* 📄 **Policy / Checklist** → JSON (`windows_lab.json`)
* 🎯 เพิ่ม/ลด/แก้ไข control → *ไม่ต้องแก้โค้ด*

แนวคิดนี้สอดคล้องกับเครื่องมือระดับองค์กร เช่น CIS-CAT, OpenSCAP และระบบ Compliance Automation

---

## 2. คุณสมบัติของโปรแกรม (Features)

* Audit การตั้งค่าความปลอดภัยของ Windows
* Enforce (แก้ไขค่า) สำหรับ **Lab / VM เท่านั้น**
* ใช้งานได้ทั้ง:

  * CLI (Command Line)
  * GUI (Tkinter)
* ให้ผลลัพธ์เป็น:

  * PASS / FAIL / ENFORCED
* Mapping กับ:

  * CIS Controls v8
  * NIST SP 800 series
* Checklist อยู่ในรูปแบบ JSON (อ่านง่าย แก้ไขง่าย)

---

## 3. โครงสร้างโฟลเดอร์ (Project Structure)

```
winsec_scanner/
├── scanner.py
├── README.md
└── checks/
    └── windows_lab.json
```

---

## 4. ความต้องการของระบบ (Requirements)

* Windows 10 / 11
* Python ≥ 3.9
* PowerShell (ติดมากับ Windows)
* สิทธิ์ Administrator (จำเป็นเฉพาะโหมด Enforce)

ตรวจสอบ Python:

```powershell
python --version
```

---

## 5. วิธีรันโปรแกรม (How to Run)

### 5.1 Audit Mode (แนะนำสำหรับนักศึกษา)

```powershell
python scanner.py --checklist checks\windows_lab.json
```

ผลลัพธ์ตัวอย่าง:

```
[PASS] Remote Desktop disabled -> fDenyTSConnections=1
[FAIL] AutoAdminLogon disabled -> AutoAdminLogon=1
```

---

### 5.2 Enforce Mode (ใช้เฉพาะ Lab / VM)

> ⚠️ ต้อง Run PowerShell / CMD แบบ Administrator

```powershell
python scanner.py --mode enforce --checklist checks\windows_lab.json
```

โปรแกรมจะ:

1. ตรวจสอบค่า
2. แก้ไขค่าที่ไม่ผ่าน (เฉพาะรายการที่กำหนด enforce)
3. ตรวจซ้ำ (re-check)

---

### 5.3 GUI Mode (เหมาะสำหรับการสอน)

```powershell
python scanner.py --gui --checklist checks\windows_lab.json
```

GUI แสดง:

* Checklist ทั้งหมด
* Risk / Status / Evidence
* ปุ่ม Audit และ Enforce

---

## 6. แนวคิด Checklist แบบ JSON (Core Concept)

ในระบบนี้:

> **Security Checklist = Data (JSON)**
> **Scanner = Engine**

Checklist ทุกข้อถูกนิยามใน JSON โดยไม่ผูกกับโค้ด Python

---

## 7. โครงสร้าง JSON Checklist (JSON Structure)

### 7.1 โครงสร้างระดับบน (Top-Level)

```json
{
  "meta": { ... },
  "items": [ ... ]
}
```

#### meta

ใช้เก็บข้อมูลเชิงเอกสาร (ไม่เกี่ยวกับการ scan)

```json
"meta": {
  "name": "Windows Standalone Security Lab",
  "version": "1.0",
  "baseline": "CIS IG1",
  "platform": "windows"
}
```

---

### 7.2 โครงสร้าง Checklist 1 ข้อ (Item)

```json
{
  "id": 13,
  "description": "Remote Desktop disabled",
  "risk": "Medium",
  "cis": "CIS v8 12.7",
  "nist": "AC-17",

  "check": {
    "type": "registry_dword",
    "path": "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
    "value_name": "fDenyTSConnections",
    "expected": 1
  },

  "enforce": {
    "type": "registry_dword",
    "value": 1
  }
}
```

---

## 8. ประเภทของ `check.type` ที่รองรับ

### 8.1 Registry

| type                  | ความหมาย                       |
| --------------------- | ------------------------------ |
| `registry_dword`      | DWORD ต้องเท่ากับ expected     |
| `registry_string`     | STRING ต้องเท่ากับ expected    |
| `registry_string_not` | STRING ต้องไม่เท่ากับ expected |

---

### 8.2 PowerShell

| type                         | คำอธิบาย                       |
| ---------------------------- | ------------------------------ |
| `powershell_bool`            | ผลลัพธ์ต้องเป็น true/false     |
| `powershell_string`          | ผลลัพธ์ต้องตรงกับ expected     |
| `powershell_string_contains` | output ต้องมีข้อความ expected  |
| `powershell_not_equals`      | output ต้องไม่เท่ากับ expected |

---

### 8.3 System / Policy

| type              | ใช้ตรวจ                         |
| ----------------- | ------------------------------- |
| `service_running` | ตรวจ Windows Service            |
| `auditpol`        | ตรวจ Audit Policy               |
| `secedit_min`     | ค่า policy ต้อง ≥ expected      |
| `secedit_equals`  | ค่า policy ต้องเท่ากับ expected |

---

## 9. การเพิ่ม Checklist ใหม่ (How to Add New Control)

**ไม่ต้องแก้ Python**

1. เปิด `windows_lab.json`
2. เพิ่ม object ใหม่ใน `items[]`
3. ระบุ:

   * risk
   * CIS / NIST
   * check.type
   * expected value

ตัวอย่าง (เพิ่ม AutoRun):

```json
{
  "id": 21,
  "description": "Disable AutoRun",
  "risk": "Medium",
  "cis": "CIS v8 10.3",
  "nist": "SI-3",
  "check": {
    "type": "registry_dword",
    "path": "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
    "value_name": "NoDriveTypeAutoRun",
    "expected": 255
  }
}
```

---

## 10. แนวทางการใช้งานในการเรียนการสอน

### สำหรับนักศึกษา

* ใช้ **Audit Mode**
* วิเคราะห์:

  * PASS / FAIL
  * Risk
  * Evidence
* แก้ไข JSON เป็น Assignment

### สำหรับอาจารย์

* ใช้ Enforce ใน Lab
* ตรวจงานจาก:

  * JSON ที่นักศึกษาสร้าง
  * Output จาก scanner
* ใช้ JSON เป็น Rubric ได้โดยตรง

---

## 11. ข้อควรระวัง (Important Notes)

* ❌ ห้ามใช้ Enforce บนเครื่อง Production
* ✅ แนะนำใช้งานบน VM + Snapshot
* JSON นี้ออกแบบเพื่อ **การศึกษา**

---

## 12. สรุป (Summary)

ระบบนี้ช่วยให้นักศึกษาเข้าใจว่า:

> Registry / Policy ≠ แค่ Setting
> แต่คือ **Attack Surface, Control Point และ Evidence**

และสะท้อนแนวคิดสมัยใหม่ของ Cybersecurity:

* Policy-as-Code
* Automation-Driven Security
* Compliance-Aware Design

