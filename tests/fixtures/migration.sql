ALTER TABLE users ADD COLUMN phone_number VARCHAR(255) NOT NULL;
UPDATE users SET active = true;
ALTER TABLE customers DROP COLUMN age;
CREATE INDEX idx_users_email ON users(email);
ALTER TABLE users RENAME COLUMN name TO full_name;
