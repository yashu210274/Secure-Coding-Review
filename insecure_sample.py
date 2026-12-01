# Deliberately insecure training sample. Do not deploy.
password = "demo-password"
import random
import hashlib
import os

user_input = input("Expression: ")
print(eval(user_input))
os.system("echo " + user_input)
print(hashlib.md5(b"sample").hexdigest())
print(random.randint(1, 100))
query = f"SELECT * FROM users WHERE name = '{user_input}'"
