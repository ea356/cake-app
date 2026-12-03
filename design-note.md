# ケーキ売上管理APIの設計

## テーマ
ケーキの売上を記録して管理するためのアプリ


##　エンドポイント
http://localhost:8080

1. POST	/register	会員登録（メールアドレスとパスワード）	
2. POST	/login		ログインしてトークンを受け取る
3. GET	/cakes		ケーキの一覧を取得			
4. POST	/cakes		ケーキを登録（ケーキ名・販売開始日・価格）	
5. GET	/sales		売上の一覧を取得
6. POST	/sales		売上を登録（日付・cake_id・個数）


##　データベースとの連携

- cakesテーブル（cake_id、cake_name、start_date、price）
  - GET /cakesではSELECTで一覧を取得し、POST /cakesではINSERTで追加

- salesテーブル（sale_id、sale_date、cake_id、cake_name、quantity、sales_amount）
  - GET /salesではSELECTで一覧を取得し、POST /salesではINSERTで追加
  - POST /salesでは、INSERTの前にcakesテーブルをSELECTしてケーキ名と価格を取得し、ケーキ名と売上金額（価格×個数）を設定

- usersテーブル（user_id、email、password_hash、created_at）
  - POST /registerではINSERTで会員を追加し、POST /loginではSELECTでパスワードのハッシュを取得して照合


##安全にする工夫
- JWTを使ったログイン認証を追加
- JWTの署名鍵と、データベースのパスワードを含む DATABASE_URLは、.envに記載
- ログインした人だけが記録の読み書きができる
- ログイン失敗時のメッセージを統一し、メールアドレスが未登録でも、パスワードが違っても「メールアドレスまたはパスワードが正しくありません」と返す
- エラーの詳細を利用者に見せない。サーバー内部のエラーの詳しい内容は、サーバーのログにだけ出す
- パスワードはハッシュ化して保存
- 入力内容（日付の形式、個数が1以上か、パスワードが8文字以上か、リクエスト1MB以下など）のチェックを行い、おかしなデータの登録や、巨大なデータの送りつけを防止


