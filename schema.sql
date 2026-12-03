-- ケーキ売上管理アプリ用スキーマ
-- 実行方法: psql -d cake_sales_app -f schema.sql

-- ケーキマスタ
CREATE TABLE IF NOT EXISTS cakes (
    cake_id    SERIAL       PRIMARY KEY,               -- ケーキ番号
    cake_name  VARCHAR(100) NOT NULL,                  -- ケーキ名
    start_date DATE         NOT NULL,                  -- 販売開始日
    price      INTEGER      NOT NULL CHECK (price >= 0) -- 価格（円）
);

COMMENT ON TABLE  cakes            IS 'ケーキマスタ';
COMMENT ON COLUMN cakes.cake_id    IS 'ケーキ番号';
COMMENT ON COLUMN cakes.cake_name  IS 'ケーキ名';
COMMENT ON COLUMN cakes.start_date IS '販売開始日';
COMMENT ON COLUMN cakes.price      IS '価格（円）';

-- 売上管理表
CREATE TABLE IF NOT EXISTS sales (
    sale_id      SERIAL       PRIMARY KEY,                                -- 売上ID
    sale_date    DATE         NOT NULL,                                   -- 日付
    cake_id      INTEGER      NOT NULL REFERENCES cakes (cake_id),        -- ケーキ番号
    cake_name    VARCHAR(100) NOT NULL,                                   -- ケーキ名
    quantity     INTEGER      NOT NULL CHECK (quantity >= 0),             -- 販売個数
    sales_amount INTEGER      NOT NULL CHECK (sales_amount >= 0)          -- 売上金額（円）
);

COMMENT ON TABLE  sales              IS '売上管理表';
COMMENT ON COLUMN sales.sale_id      IS '売上ID';
COMMENT ON COLUMN sales.sale_date    IS '日付';
COMMENT ON COLUMN sales.cake_id      IS 'ケーキ番号';
COMMENT ON COLUMN sales.cake_name    IS 'ケーキ名';
COMMENT ON COLUMN sales.quantity     IS '販売個数';
COMMENT ON COLUMN sales.sales_amount IS '売上金額（円）';

-- 会員
CREATE TABLE IF NOT EXISTS users (
    user_id       SERIAL       PRIMARY KEY,                    -- 会員ID
    email         VARCHAR(255) NOT NULL UNIQUE,                -- メールアドレス
    password_hash VARCHAR(255) NOT NULL,                       -- パスワード（bcryptハッシュ）
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP -- 登録日時
);

COMMENT ON TABLE  users               IS '会員';
COMMENT ON COLUMN users.user_id       IS '会員ID';
COMMENT ON COLUMN users.email         IS 'メールアドレス';
COMMENT ON COLUMN users.password_hash IS 'パスワード（bcryptハッシュ）';
COMMENT ON COLUMN users.created_at    IS '登録日時';
