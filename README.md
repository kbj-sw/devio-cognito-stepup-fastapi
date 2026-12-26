# devio-cognito-stepup-fastapi

## このリポジトリについて

DevelopersIO（dev.classmethod.jp）の記事で使ったサンプルコードです。

リージョンは東京（`ap-northeast-1`）を前提にしているので、`AWS_DEFAULT_REGION=ap-northeast-1` を設定し、`setup_pool.py`、`demo.py` の順に実行してください。`setup_pool.py` が作る `.state.json` にはパスワードと TOTP の秘密鍵が入るので、コミットしないでください。試したあとは `setup_pool.py --delete` でユーザープールを削除できます。

依存関係と実行には同梱の `requirements.txt` を使ってください。
