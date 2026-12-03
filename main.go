package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/mail"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/joho/godotenv"
	"github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"
)

// トークンの有効期限
const tokenTTL = 24 * time.Hour

// Cake はケーキマスタ（cakes）の1行を表す。
type Cake struct {
	CakeID    int    `json:"cake_id"`
	CakeName  string `json:"cake_name"`
	StartDate string `json:"start_date"` // YYYY-MM-DD
	Price     int    `json:"price"`
}

// CreateCakeRequest は POST /cakes のリクエストボディ。
type CreateCakeRequest struct {
	CakeName  string `json:"cake_name"`
	StartDate string `json:"start_date"`
	Price     *int   `json:"price"`
}

// Sale は売上管理表（sales）の1行を表す。
type Sale struct {
	SaleID      int    `json:"sale_id"`
	SaleDate    string `json:"sale_date"` // YYYY-MM-DD
	CakeID      int    `json:"cake_id"`
	CakeName    string `json:"cake_name"`
	Quantity    int    `json:"quantity"`
	SalesAmount int    `json:"sales_amount"`
}

// CreateSaleRequest は POST /sales のリクエストボディ。
// cake_name と sales_amount はケーキマスタから自動で設定する。
type CreateSaleRequest struct {
	SaleDate string `json:"sale_date"`
	CakeID   int    `json:"cake_id"`
	Quantity int    `json:"quantity"`
}

// AuthRequest は POST /register と POST /login のリクエストボディ。
type AuthRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type ctxKey string

const userIDKey ctxKey = "user_id"

var (
	db        *sql.DB
	jwtSecret []byte
)

func main() {
	if err := godotenv.Load(); err != nil {
		log.Fatalf(".env の読み込みに失敗しました: %v", err)
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL が設定されていません")
	}
	jwtSecret = []byte(os.Getenv("JWT_SECRET"))
	if len(jwtSecret) == 0 {
		log.Fatal("JWT_SECRET が設定されていません")
	}
	if len(jwtSecret) < 32 {
		log.Fatal("JWT_SECRET は32文字以上にしてください")
	}

	var err error
	db, err = sql.Open("postgres", dsn)
	if err != nil {
		log.Fatalf("DB設定エラー: %v", err)
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		log.Fatalf("DBに接続できません: %v", err)
	}
	log.Println("DBに接続しました")

	mux := http.NewServeMux()
	// 認証不要
	mux.HandleFunc("POST /register", register)
	mux.HandleFunc("POST /login", login)
	// 認証必須（Authorization: Bearer <token>）
	mux.HandleFunc("GET /cakes", requireAuth(getCakes))
	mux.HandleFunc("POST /cakes", requireAuth(createCake))
	mux.HandleFunc("GET /sales", requireAuth(getSales))
	mux.HandleFunc("POST /sales", requireAuth(createSale))

	log.Println("サーバーを起動しました: http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}

// ---------- 会員登録・ログイン ----------

// POST /register：会員登録
func register(w http.ResponseWriter, r *http.Request) {
	var req AuthRequest
	if !decodeJSON(w, r, &req, "email, password を JSON で指定してください") {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "メールアドレスの形式が正しくありません")
		return
	}
	if len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "パスワードは8文字以上にしてください")
		return
	}
	if len(req.Password) > 72 { // bcrypt は72バイトまでしか扱えない
		writeError(w, http.StatusBadRequest, "パスワードは72バイト以内にしてください")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		log.Printf("パスワードのハッシュ化に失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "会員登録に失敗しました")
		return
	}

	var userID int
	err = db.QueryRow(
		`INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING user_id`,
		email, string(hash),
	).Scan(&userID)
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" { // unique_violation
		writeError(w, http.StatusConflict, "このメールアドレスは既に登録されています")
		return
	}
	if err != nil {
		log.Printf("会員登録に失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "会員登録に失敗しました")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"user_id": userID, "email": email})
}

// POST /login：ログインしてJWTを発行
func login(w http.ResponseWriter, r *http.Request) {
	var req AuthRequest
	if !decodeJSON(w, r, &req, "email, password を JSON で指定してください") {
		return
	}
	email, _ := normalizeEmail(req.Email)

	var userID int
	var hash string
	err := db.QueryRow(`SELECT user_id, password_hash FROM users WHERE email = $1`, email).Scan(&userID, &hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		log.Printf("ログイン処理に失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "ログインに失敗しました")
		return
	}
	// メールアドレスが存在しない場合も、存在する場合と同じメッセージを返す
	if errors.Is(err, sql.ErrNoRows) ||
		bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
		writeError(w, http.StatusUnauthorized, "メールアドレスまたはパスワードが正しくありません")
		return
	}

	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   strconv.Itoa(userID),
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(tokenTTL)),
	})
	signed, err := token.SignedString(jwtSecret)
	if err != nil {
		log.Printf("トークンの発行に失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "ログインに失敗しました")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":      signed,
		"token_type": "Bearer",
		"expires_in": int(tokenTTL.Seconds()),
	})
}

// requireAuth は Authorization: Bearer <token> を検証し、未ログインなら 401 を返す。
func requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tokenStr, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || tokenStr == "" {
			writeError(w, http.StatusUnauthorized, "ログインが必要です（Authorization: Bearer <token> を指定してください）")
			return
		}

		claims := &jwt.RegisteredClaims{}
		_, err := jwt.ParseWithClaims(tokenStr, claims,
			func(t *jwt.Token) (any, error) { return jwtSecret, nil },
			jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
			jwt.WithExpirationRequired(),
		)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "トークンが無効か、有効期限が切れています")
			return
		}
		userID, err := strconv.Atoi(claims.Subject)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "トークンが無効か、有効期限が切れています")
			return
		}

		ctx := context.WithValue(r.Context(), userIDKey, userID)
		next(w, r.WithContext(ctx))
	}
}

// ---------- ケーキマスタ ----------

// GET /cakes：ケーキの一覧を取得
func getCakes(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(`SELECT cake_id, cake_name, start_date, price FROM cakes ORDER BY cake_id`)
	if err != nil {
		log.Printf("ケーキ一覧の取得に失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "ケーキ一覧の取得に失敗しました")
		return
	}
	defer rows.Close()

	cakes := []Cake{}
	for rows.Next() {
		var c Cake
		var d time.Time
		if err := rows.Scan(&c.CakeID, &c.CakeName, &d, &c.Price); err != nil {
			log.Printf("ケーキデータの読み取りに失敗: %v", err)
			writeError(w, http.StatusInternalServerError, "ケーキ一覧の取得に失敗しました")
			return
		}
		c.StartDate = d.Format("2006-01-02")
		cakes = append(cakes, c)
	}
	if err := rows.Err(); err != nil {
		log.Printf("ケーキデータの読み取りに失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "ケーキ一覧の取得に失敗しました")
		return
	}

	writeJSON(w, http.StatusOK, cakes)
}

// POST /cakes：ケーキを新規登録
func createCake(w http.ResponseWriter, r *http.Request) {
	var req CreateCakeRequest
	if !decodeJSON(w, r, &req, "cake_name, start_date, price を JSON で指定してください") {
		return
	}
	name := strings.TrimSpace(req.CakeName)
	if name == "" || len([]rune(name)) > 100 {
		writeError(w, http.StatusBadRequest, "cake_name は1〜100文字で指定してください")
		return
	}
	startDate, err := time.Parse("2006-01-02", req.StartDate)
	if err != nil {
		writeError(w, http.StatusBadRequest, "start_date は YYYY-MM-DD 形式で指定してください")
		return
	}
	if req.Price == nil || *req.Price < 0 {
		writeError(w, http.StatusBadRequest, "price は0以上の数値で指定してください")
		return
	}

	c := Cake{CakeName: name, StartDate: startDate.Format("2006-01-02"), Price: *req.Price}
	err = db.QueryRow(
		`INSERT INTO cakes (cake_name, start_date, price) VALUES ($1, $2, $3) RETURNING cake_id`,
		c.CakeName, startDate, c.Price,
	).Scan(&c.CakeID)
	if err != nil {
		log.Printf("ケーキの登録に失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "ケーキの登録に失敗しました")
		return
	}

	writeJSON(w, http.StatusCreated, c)
}

// ---------- 売上管理 ----------

// GET /sales：売上の一覧を取得
func getSales(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(`
		SELECT sale_id, sale_date, cake_id, cake_name, quantity, sales_amount
		FROM sales
		ORDER BY sale_date, sale_id`)
	if err != nil {
		log.Printf("売上一覧の取得に失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "売上一覧の取得に失敗しました")
		return
	}
	defer rows.Close()

	sales := []Sale{}
	for rows.Next() {
		var s Sale
		var d time.Time
		if err := rows.Scan(&s.SaleID, &d, &s.CakeID, &s.CakeName, &s.Quantity, &s.SalesAmount); err != nil {
			log.Printf("売上データの読み取りに失敗: %v", err)
			writeError(w, http.StatusInternalServerError, "売上一覧の取得に失敗しました")
			return
		}
		s.SaleDate = d.Format("2006-01-02")
		sales = append(sales, s)
	}
	if err := rows.Err(); err != nil {
		log.Printf("売上データの読み取りに失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "売上一覧の取得に失敗しました")
		return
	}

	writeJSON(w, http.StatusOK, sales)
}

// POST /sales：売上を新規登録
func createSale(w http.ResponseWriter, r *http.Request) {
	var req CreateSaleRequest
	if !decodeJSON(w, r, &req, "sale_date, cake_id, quantity を JSON で指定してください") {
		return
	}

	saleDate, err := time.Parse("2006-01-02", req.SaleDate)
	if err != nil {
		writeError(w, http.StatusBadRequest, "sale_date は YYYY-MM-DD 形式で指定してください")
		return
	}
	if req.CakeID <= 0 {
		writeError(w, http.StatusBadRequest, "cake_id は1以上で指定してください")
		return
	}
	if req.Quantity <= 0 {
		writeError(w, http.StatusBadRequest, "quantity は1以上で指定してください")
		return
	}

	// ケーキマスタからケーキ名と価格を取得
	var cakeName string
	var price int
	err = db.QueryRow(`SELECT cake_name, price FROM cakes WHERE cake_id = $1`, req.CakeID).Scan(&cakeName, &price)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusBadRequest, "指定された cake_id のケーキは存在しません")
		return
	}
	if err != nil {
		log.Printf("ケーキ情報の取得に失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "売上の登録に失敗しました")
		return
	}

	s := Sale{
		SaleDate:    saleDate.Format("2006-01-02"),
		CakeID:      req.CakeID,
		CakeName:    cakeName,
		Quantity:    req.Quantity,
		SalesAmount: price * req.Quantity,
	}
	err = db.QueryRow(`
		INSERT INTO sales (sale_date, cake_id, cake_name, quantity, sales_amount)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING sale_id`,
		saleDate, s.CakeID, s.CakeName, s.Quantity, s.SalesAmount,
	).Scan(&s.SaleID)
	if err != nil {
		log.Printf("売上の登録に失敗: %v", err)
		writeError(w, http.StatusInternalServerError, "売上の登録に失敗しました")
		return
	}

	writeJSON(w, http.StatusCreated, s)
}

// ---------- 共通処理 ----------

// decodeJSON はリクエストボディを v に読み込む。失敗したら 400 を返して false を返す。
func decodeJSON(w http.ResponseWriter, r *http.Request, v any, hint string) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "リクエストボディが不正です（"+hint+"）")
		return false
	}
	return true
}

// normalizeEmail はメールアドレスを小文字にそろえ、形式をチェックする。
func normalizeEmail(s string) (string, bool) {
	email := strings.ToLower(strings.TrimSpace(s))
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || len(email) > 255 {
		return email, false
	}
	return email, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("レスポンスの書き込みに失敗: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
