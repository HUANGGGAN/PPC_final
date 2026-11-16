faker -> database + user email list
attacker SMTP -> mailpit
python fetch email from mailpit(8025) -> database


# Faker

Write a python code Faker.py that generate a list of

- Name
- registrtation date, year, month, date
- email, use real domain name that used in real world case
- something that user bought before, we will use list of {ID, bought_time} for this format

and send this to database(SQLite)

# Attacker

Write a python code SendMail.py, that get emails from the database(SQLite).

Send phishing mail to those email(for now, send 3 types of phishing mail, for a single email, randomly choose one format)

Send to localhost:1025

# Mailpit

Already set up, port 1025 to receive mail, 8025 for webpage and api

# Catch Mail

Write a python code CatchMail.py to receive emails from mailpit. Send these mail to another database

# Display

From the mail downloaded from mailpit, read from the database and display latest 10 emails