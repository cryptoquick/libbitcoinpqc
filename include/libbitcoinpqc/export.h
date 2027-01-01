#ifndef BITCOIN_PQC_EXPORT_H
#define BITCOIN_PQC_EXPORT_H

#if defined(_WIN32) || defined(__CYGWIN__)
#  ifdef BITCOIN_PQC_BUILD_SHARED
#    define BITCOIN_PQC_API __declspec(dllexport)
#  elif defined(BITCOIN_PQC_USE_DLL)
#    define BITCOIN_PQC_API __declspec(dllimport)
#  else
#    define BITCOIN_PQC_API
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define BITCOIN_PQC_API __attribute__((visibility("default")))
#else
#  define BITCOIN_PQC_API
#endif

#endif /* BITCOIN_PQC_EXPORT_H */
