#ifndef NATIVETLS_IMP_SECURITY_FRAMEWORK_IMP_SECURITY_FRAMEWORK_WRAPPER_H
#define NATIVETLS_IMP_SECURITY_FRAMEWORK_IMP_SECURITY_FRAMEWORK_WRAPPER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void* nativetlsImpSecurityFrameworkCcSha224(void* data, uint32_t len, void* md);
void* nativetlsImpSecurityFrameworkCcSha256(void* data, uint32_t len, void* md);
void* nativetlsImpSecurityFrameworkCcSha384(void* data, uint32_t len, void* md);
void* nativetlsImpSecurityFrameworkCcSha512(void* data, uint32_t len, void* md);

#ifdef __cplusplus
}
#endif

#endif /* NATIVETLS_IMP_SECURITY_FRAMEWORK_IMP_SECURITY_FRAMEWORK_WRAPPER_H */
