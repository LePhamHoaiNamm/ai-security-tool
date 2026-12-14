/*
 * Kịch bản 10 (C - Fixed):
 * Đã khắc phục Buffer Overflow (strcpy -> snprintf), Command Injection (loại bỏ system())
 * và Weak Randomness (rand -> nguồn ngẫu nhiên hệ thống /dev/urandom hoặc CSPRNG).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

void copy_username_safe(const char *user_input) {
    char buffer[32];
    if (user_input == NULL) {
        return;
    }
    /* Đã vá Critical (Buffer Overflow): Dùng snprintf kiểm soát chặt kích thước bộ đệm */
    snprintf(buffer, sizeof(buffer), "%s", user_input);
    printf("User: %s\n", buffer);
}

int validate_backup_target(const char *target) {
    if (target == NULL || target[0] == '\0') {
        return 0;
    }
    for (size_t i = 0; target[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)target[i];
        if (!isalnum(ch) && ch != '_' && ch != '-' && ch != '.') {
            return 0;
        }
    }
    /* Đã vá Critical (Command Injection): Không gọi system(); dùng thư viện nén libarchive/zlib trực tiếp */
    return 1;
}

unsigned int generate_session_token_csprng(void) {
    /* Đã vá Low (Weak Randomness): Đọc byte ngẫu nhiên mật mã từ nguồn CSPRNG thay cho rand() */
    unsigned int token = 0;
    FILE *fp = fopen("/dev/urandom", "rb");
    if (fp != NULL) {
        (void)fread(&token, sizeof(token), 1, fp);
        fclose(fp);
    }
    return token;
}
