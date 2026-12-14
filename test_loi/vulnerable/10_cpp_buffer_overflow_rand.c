/*
 * Kịch bản 10 (C - Vulnerable):
 * Buffer Overflow (strcpy) + OS Command Injection (system) + Weak Randomness (rand)
 * Mức độ dự kiến: Critical (strcpy, system), Low (rand)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void copy_username_unsafe(const char *user_input) {
    char buffer[32];
    /* Lỗ hổng Critical (A06:2021): strcpy không kiểm tra kích thước bộ đệm đích */
    strcpy(buffer, user_input);
    printf("User: %s\n", buffer);
}

void run_backup_command(const char *target) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "tar -czf backup.tar.gz %s", target);
    /* Lỗ hổng Critical (A03:2021): Thực thi chuỗi lệnh qua system() gây Command Injection */
    system(cmd);
}

int generate_session_token_weak(void) {
    /* Lỗ hổng Low (A02:2021): rand() không an toàn cho mục đích tạo token bảo mật */
    return rand();
}
