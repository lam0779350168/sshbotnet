
import smtplib
import time
from email.mime.text import MIMEText
from getpass import getpass

sender = input("Nhap Gmail cua ban: ")
password = getpass("Nhap App Password: ")

receiver = sender
total = 20

server = smtplib.SMTP("smtp.gmail.com", 587)
server.starttls()
server.login(sender, password)

for i in range(1, total + 1):
    message = MIMEText(
        f"Email kiem thu SMTP so {i}/20 tu Kali Linux."
    )
    message["Subject"] = f"SMTP Test {i}/20"
    message["From"] = sender
    message["To"] = receiver

    server.sendmail(
        sender, receiver, message.as_string()
    )

    print(f"Da gui email kiem thu {i}/20")

    if i < total:
        time.sleep(10)

server.quit()
print("Hoan thanh kiem thu SMTP!")
