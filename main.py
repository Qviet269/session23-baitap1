from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt


app = FastAPI()


# ============================================================
# CẤU HÌNH JWT
# ============================================================

SECRET_KEY = "training-secret-key"
ALGORITHM = "HS256"


# OAuth2PasswordBearer dùng để lấy JWT từ Header:
# Authorization: Bearer <token>
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


# ============================================================
# DỮ LIỆU USER GIẢ
# ============================================================

USERS = {

    "alice": {
        "username": "alice",
        "full_name": "Alice Nguyen",
        "role": "user",
        "is_active": True,
    },

    "bob": {
        "username": "bob",
        "full_name": "Bob Tran",
        "role": "user",
        "is_active": False,
    },

}


# ============================================================
# API TẠO TOKEN ĐỂ TEST
# ============================================================

@app.get("/issue-token/{username}")
def issue_token(username: str, expired: bool = False):

    if username not in USERS:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    # Nếu expired=True:
    # Token được tạo với thời gian hết hạn trong quá khứ
    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=-5 if expired else 30
    )

    token = jwt.encode(
        {
            "sub": username,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }


# ============================================================
# PHẦN 1 - PHÁT HIỆN LỖI
# ============================================================

# LỖI CỦA SOURCE CODE CŨ:
#
# payload = jwt.get_unverified_claims(token)
#
# get_unverified_claims() chỉ đọc Payload của JWT
# mà KHÔNG kiểm tra:
#
# 1. Signature có đúng hay không.
# 2. Token đã hết hạn hay chưa.
#
# Vì vậy người dùng có thể:
#
# - Sử dụng token đã hết hạn nhưng vẫn được truy cập.
# - Sửa Payload, ví dụ đổi:
#       "sub": "alice"
#   thành:
#       "sub": "bob"
#   mà source code cũ vẫn tin dữ liệu đã sửa.
#
# Đây là lỗi bảo mật vì server đang tin trực tiếp
# vào dữ liệu trong JWT mà chưa xác thực Signature.
#
#
# TEST CASE 1 - TOKEN HỢP LỆ
#
# Gọi:
# GET /issue-token/alice
#
# Sau đó lấy access_token và gọi:
# GET /users/me
#
# Kết quả mong đợi:
# 200 OK
#
# Kết quả thực tế của source code cũ:
# 200 OK
#
#
# TEST CASE 2 - TOKEN HẾT HẠN
#
# Gọi:
# GET /issue-token/alice?expired=true
#
# Sau đó dùng token nhận được gọi:
# GET /users/me
#
# Kết quả mong đợi:
# 401 Unauthorized
#
# Kết quả thực tế của source code cũ:
# 200 OK
#
# Nguyên nhân:
# get_unverified_claims() không kiểm tra exp.
#
#
# TEST CASE 3 - TÀI KHOẢN BỊ KHÓA
#
# Gọi:
# GET /issue-token/bob
#
# Bob có:
# "is_active": False
#
# Sau đó dùng token Bob gọi:
# GET /users/me
#
# Kết quả mong đợi:
# 403 Forbidden
#
# Kết quả thực tế của source code cũ:
# 200 OK
#
# Nguyên nhân:
# get_current_user() cũ không kiểm tra is_active.
#
#
# TEST CASE 4 - TOKEN BỊ CHỈNH SỬA
#
# Người dùng sửa Payload:
#
# "sub": "alice"
#
# thành:
#
# "sub": "bob"
#
# nhưng không ký lại Signature.
#
# Kết quả mong đợi:
# 401 Unauthorized
#
# Source code cũ có thể chấp nhận Payload đã bị sửa
# vì get_unverified_claims() không kiểm tra Signature.


# ============================================================
# PHẦN 2 - SOURCE CODE ĐÃ SỬA
# ============================================================

def get_current_user(
    token: str = Depends(oauth2_scheme)
):

    # --------------------------------------------------------
    # BƯỚC 1: KIỂM TRA JWT
    # --------------------------------------------------------

    try:

        # jwt.decode() sẽ kiểm tra:
        #
        # 1. Signature có đúng SECRET_KEY không.
        # 2. Algorithm có đúng không.
        # 3. Token có hết hạn theo exp hay không.
        #
        # Nếu tất cả hợp lệ -> trả về Payload.

        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

    # Token đã hết hạn
    except jwt.ExpiredSignatureError:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        )

    # Token sai Signature hoặc JWT không hợp lệ
    except jwt.JWTError:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )


    # --------------------------------------------------------
    # BƯỚC 2: KIỂM TRA SUB
    # --------------------------------------------------------

    # Lấy username từ claim "sub"
    username = payload.get("sub")

    # Nếu JWT không có sub
    # -> không biết token thuộc về user nào
    if username is None:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )


    # --------------------------------------------------------
    # BƯỚC 3: KIỂM TRA USER CÓ TỒN TẠI KHÔNG
    # --------------------------------------------------------

    # Tìm user trong USERS dựa vào username
    user = USERS.get(username)

    # Không tìm thấy user
    if user is None:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )


    # --------------------------------------------------------
    # BƯỚC 4: KIỂM TRA TÀI KHOẢN CÓ ĐANG HOẠT ĐỘNG KHÔNG
    # --------------------------------------------------------

    # Nếu is_active = False
    # -> tài khoản đã bị khóa
    if not user["is_active"]:

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )


    # --------------------------------------------------------
    # BƯỚC 5: USER HỢP LỆ
    # --------------------------------------------------------

    # Trả user về cho endpoint /users/me
    return user


# ============================================================
# API /users/me
# ============================================================

@app.get("/users/me")
def read_current_user(
    current_user: dict = Depends(get_current_user)
):

    return current_user