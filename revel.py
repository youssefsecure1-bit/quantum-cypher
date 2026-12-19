"""
Quantum Cypher - Reveal Script
سكريبت لاستخراج البيانات السرية المشفرة من الصور
"""

from stegano import lsb
from PIL import Image
import os
import sys
import base64
import hashlib
from cryptography.fernet import Fernet

def generate_key_from_password(password):
    """توليد مفتاح تشفير من الباسوورد"""
    return base64.urlsafe_b64encode(hashlib.sha256(password.encode()).digest())

def decrypt_data(token: bytes, password: str) -> bytes:
    """فك التشفير باستخدام الباسوورد"""
    key = generate_key_from_password(password)
    fernet = Fernet(key)
    return fernet.decrypt(token)

def reveal_message(image_path, password):
    """
    استخراج بيانات سرية مشفرة من صورة
    
    Args:
        image_path: مسار الصورة التي تحتوي على البيانات المخفية
        password: كلمة المرور لفك التشفير
        
    Returns:
        dict: معلومات البيانات المستخرجة أو None في حالة الفشل
    """
    try:
        # التحقق من وجود الملف
        if not os.path.exists(image_path):
            print(f"❌ خطأ: الملف '{image_path}' غير موجود")
            print("\n💡 الصور المتاحة في المجلد الحالي:")
            files = [f for f in os.listdir('.') if f.lower().endswith(('.png', '.jpg', '.jpeg', '.bmp'))]
            if files:
                for i, f in enumerate(files, 1):
                    print(f"   {i}. {f}")
            else:
                print("   لا توجد صور في المجلد الحالي")
            return None
        
        # التحقق من صحة الصورة
        try:
            img = Image.open(image_path)
            img.verify()
            img = Image.open(image_path)
        except Exception:
            print("❌ خطأ: الملف ليس صورة صالحة")
            return None
        
        print("🔍 جاري البحث عن البيانات المخفية...")
        
        # استخراج البيانات
        hidden_data = lsb.reveal(img)
        
        if not hidden_data:
            print("⚠️ لا توجد بيانات مخفية في هذه الصورة")
            return None
        
        # فك التشفير
        try:
            print("🔓 جاري فك التشفير...")
            encrypted_data = base64.b64decode(hidden_data.encode('utf-8'))
            decrypted_data = decrypt_data(encrypted_data, password)
            
            # معالجة البيانات المفككة
            if decrypted_data.startswith(b"file:"):
                # ملف مخفي
                parts = decrypted_data.split(b":", 2)
                filename = parts[1].decode('utf-8')
                file_content = parts[2]
                
                print("✅ تم فك التشفير بنجاح! (ملف)")
                return {
                    'type': 'file',
                    'filename': filename,
                    'content': file_content,
                    'size': len(file_content)
                }
                
            elif decrypted_data.startswith(b"text:"):
                # رسالة نصية
                message = decrypted_data.split(b":", 1)[1].decode('utf-8')
                print("✅ تم فك التشفير بنجاح! (نص)")
                return {
                    'type': 'text',
                    'content': message
                }
            else:
                print("❌ تنسيق البيانات غير معروف")
                return None
                
        except Exception as e:
            print(f"❌ فشل فك التشفير: {str(e)}")
            print("💡 تأكد من صحة كلمة المرور")
            return None
            
    except Exception as e:
        print(f"❌ حدث خطأ: {str(e)}")
        return None


def main():
    """الدالة الرئيسية"""
    
    print("=" * 50)
    print("🔓 Quantum Cypher - استخراج البيانات")
    print("=" * 50)
    
    # طلب اسم الصورة
    if len(sys.argv) > 1:
        secret_image = sys.argv[1]
    else:
        secret_image = input("📁 أدخل اسم الصورة (أو Enter لـ secret.png): ").strip()
        if not secret_image:
            secret_image = "secret.png"
    
    print(f"📁 الصورة: {secret_image}")
    
    # طلب كلمة المرور
    if len(sys.argv) > 2:
        password = sys.argv[2]
    else:
        password = input("🔑 أدخل كلمة المرور: ").strip()
    
    if not password:
        print("❌ كلمة المرور مطلوبة!")
        sys.exit(1)
    
    print("=" * 50)
    print()
    
    # تنفيذ عملية الاستخراج
    result = reveal_message(secret_image, password)
    
    if result:
        print("\n" + "=" * 50)
        
        if result['type'] == 'text':
            # رسالة نصية
            print("📩 الرسالة السرية:")
            print("=" * 50)
            print(result['content'])
            print("=" * 50)
            print(f"\n📊 معلومات:")
            print(f"   - طول الرسالة: {len(result['content'])} حرف")
            print(f"   - عدد الكلمات: {len(result['content'].split())}")
            print(f"   - حجم البيانات: {len(result['content'].encode('utf-8'))} بايت")
            
            # حفظ الرسالة في ملف نصي (اختياري)
            save_choice = input("\n💾 هل تريد حفظ الرسالة في ملف؟ (y/n): ").lower()
            if save_choice == 'y':
                output_file = "extracted_message.txt"
                with open(output_file, 'w', encoding='utf-8') as f:
                    f.write(result['content'])
                print(f"✅ تم الحفظ: {output_file}")
        
        elif result['type'] == 'file':
            # ملف مخفي
            print("📦 ملف مخفي:")
            print("=" * 50)
            print(f"📁 اسم الملف: {result['filename']}")
            print(f"📊 حجم الملف: {result['size']:,} بايت")
            
            # حفظ الملف
            output_path = f"extracted_{result['filename']}"
            with open(output_path, 'wb') as f:
                f.write(result['content'])
            print(f"✅ تم حفظ الملف: {output_path}")
        
        print("\n✨ تمت العملية بنجاح!")
        sys.exit(0)
    else:
        print("\n❌ فشلت العملية!")
        sys.exit(1)


if __name__ == "__main__":
    main()