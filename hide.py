"""
Quantum Cypher - Hide Script
سكريبت لإخفاء رسالة أو ملف سري داخل صورة مع تشفير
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

def encrypt_data(data: bytes, password: str) -> bytes:
    """تشفير البيانات باستخدام الباسوورد"""
    key = generate_key_from_password(password)
    fernet = Fernet(key)
    return fernet.encrypt(data)

def hide_message(image_path, output_path, secret_data, password):
    """
    إخفاء بيانات سرية مشفرة في صورة
    
    Args:
        image_path: مسار الصورة الأصلية
        output_path: مسار حفظ الصورة الجديدة
        secret_data: البيانات السرية (نص أو بايتات ملف)
        password: كلمة المرور للتشفير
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
            return False
        
        # التحقق من صحة الصورة
        try:
            img = Image.open(image_path)
            img.verify()
            img = Image.open(image_path).convert("RGB")
        except Exception:
            print("❌ خطأ: الملف ليس صورة صالحة")
            return False
        
        print("🔒 جاري تشفير وإخفاء البيانات...")
        
        # تشفير البيانات
        encrypted_data = encrypt_data(secret_data, password)
        data_to_hide = base64.b64encode(encrypted_data).decode('utf-8')
        
        # التحقق من السعة
        max_bytes = (img.size[0] * img.size[1] * 3) // 8
        if len(data_to_hide) > max_bytes * 0.9:
            print(f"❌ خطأ: البيانات كبيرة جداً على هذه الصورة")
            print(f"   حجم البيانات: {len(data_to_hide)} بايت")
            print(f"   السعة المتاحة: ~{int(max_bytes * 0.9)} بايت")
            return False
        
        # إخفاء البيانات
        secret_image = lsb.hide(img, data_to_hide)
        secret_image.save(output_path)
        
        print(f"✅ تم بنجاح! الصورة محفوظة: {output_path}")
        print(f"📊 معلومات:")
        print(f"   - حجم الصورة: {img.size[0]}x{img.size[1]}")
        print(f"   - حجم البيانات: {len(secret_data)} بايت")
        print(f"   - حجم الملف النهائي: {os.path.getsize(output_path) / 1024:.2f} KB")
        
        return True
        
    except Exception as e:
        print(f"❌ حدث خطأ: {str(e)}")
        return False


def main():
    """الدالة الرئيسية"""
    
    print("=" * 50)
    print("🔐 Quantum Cypher - إخفاء البيانات")
    print("=" * 50)
    
    # الحصول على اسم الصورة
    if len(sys.argv) > 1:
        original_image = sys.argv[1]
    else:
        original_image = input("📁 أدخل اسم الصورة الأصلية (أو Enter لـ original.png): ").strip()
        if not original_image:
            original_image = "original.png"
    
    # اسم الصورة الناتجة
    if len(sys.argv) > 2:
        output_image = sys.argv[2]
    else:
        output_image = input("💾 اسم الصورة الناتجة (أو Enter لـ secret.png): ").strip()
        if not output_image:
            output_image = "secret.png"
    
    # اختيار نوع البيانات
    print("\n📝 نوع البيانات:")
    print("   1. رسالة نصية")
    print("   2. ملف")
    
    choice = input("اختر (1 أو 2): ").strip()
    
    if choice == '1':
        # رسالة نصية
        if len(sys.argv) > 3:
            secret_message = sys.argv[3]
        else:
            secret_message = input("\n✍️ أدخل الرسالة السرية: ").strip()
            if not secret_message:
                print("❌ الرسالة فارغة!")
                return
        
        secret_data = f"text:{secret_message}".encode('utf-8')
        print(f"📝 الرسالة: {secret_message[:50]}{'...' if len(secret_message) > 50 else ''}")
        
    elif choice == '2':
        # ملف
        file_path = input("\n📎 أدخل مسار الملف: ").strip()
        if not os.path.exists(file_path):
            print(f"❌ الملف '{file_path}' غير موجود!")
            return
        
        with open(file_path, 'rb') as f:
            file_content = f.read()
        
        filename = os.path.basename(file_path)
        secret_data = f"file:{filename}:".encode('utf-8') + file_content
        print(f"📎 الملف: {filename} ({len(file_content)} بايت)")
    else:
        print("❌ اختيار غير صحيح!")
        return
    
    # كلمة المرور
    password = input("\n🔑 أدخل كلمة المرور للتشفير: ").strip()
    if not password:
        print("❌ كلمة المرور مطلوبة!")
        return
    
    print("\n" + "=" * 50)
    print(f"📁 الصورة الأصلية: {original_image}")
    print(f"💾 الصورة الناتجة: {output_image}")
    print("=" * 50)
    
    # تنفيذ عملية الإخفاء
    success = hide_message(original_image, output_image, secret_data, password)
    
    if success:
        print("\n💡 استخدم revel.py لاستخراج البيانات")
        print(f"💡 احفظ كلمة المرور: {password}")
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()