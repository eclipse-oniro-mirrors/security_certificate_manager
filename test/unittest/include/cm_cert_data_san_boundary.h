/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef CM_CERT_DATA_SAN_BOUNDARY_H
#define CM_CERT_DATA_SAN_BOUNDARY_H

/* subject: C=CN + CN(300 chars, longer than NAME_MAX_SIZE): subject parse must fail */
static char g_cnTooLongCert[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIFETCCA/mgAwIBAgIBATANBgkqhkiG9w0BAQsFADCCAUoxCzAJBgNVBAYTAkNO\r\n"
    "MYIBOTCCATUGA1UEAwyCASxjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2MwHhcNMjYxMjAxMTQyODU2WhcN\r\n"
    "NDYxMTI2MTQyODU2WjCCAUoxCzAJBgNVBAYTAkNOMYIBOTCCATUGA1UEAwyCASxj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2MwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCnreIh\r\n"
    "NYwu4WXmA0QaMhvVK8arky5oaGtCtUeoTGNfBdIpQw7hIZS26PN9wgf/LCILl6Ua\r\n"
    "+MI3CvznZmtrYdeT5fv+aLFhdc+N2B+KAuTJuAkkOvhYg95++4JnGiRCsZyQN7xD\r\n"
    "GABFSQ+nYfAYdd+vXmYvpBdhNl/FbdY9VXecEyFnUWizycL2FbqWtGS5HHdQLblK\r\n"
    "IZ8yMcdLbY5VpxYrireHfWxyPcm+BDDqsdATdVN3uOE0wPa5/nBem4MDMS4lAJ8V\r\n"
    "7ijXseGNvUqBGTTWU5Cetm6IFyZV8koiVHfiXqTTVQdrUzg//chQh7wPSGJ50q7s\r\n"
    "QObW+bQuqcoeeYVDAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAAsI8YEfyBfl0/mG\r\n"
    "HBLKtyUZzhH7PcBApMosxF9EFjK4E+bOuYesLHyhQzGrvenPW0gcvVpF1wlbV/e8\r\n"
    "MFjbFoly2k4cPfup/GZCCvjVpPi7WzTKlYjGlbNlBKjPJh8banAp3SROyv9+4Xau\r\n"
    "RsEjPJzc85ThnPeUhXOgeWi0dwgfKVqJLga5I/XBLQB+AzVNFYWDwDR9PMOiBPaY\r\n"
    "epPc9WuC1wbnNjFtrqYW5thqwaxJj2lF63UAq12jJYs7bQd+8CMitdnJgk9Hp56j\r\n"
    "TCgho93ZkT/omsOGsTe1mYx41ZJn2ThK5BizZdrAi5QFVlzoxwe4CgRRxPVWa3hm\r\n"
    "gUPAqpg=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: 318-char DNS then DNS:usable.san-dnslong.openharmony.com */
static char g_sanCertDnsTooLong[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIEEjCCAvqgAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NTZaFw00NjExMjYxNDI4NTZaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuWkc1dJcoaXC0c55TKNRLd5Q\r\n"
    "Wgq4mixmVj7RkkZ26LybrwBBjA45KPKgc9VfCsE2Lok5DOZim++qHqyMUlIkb0Ka\r\n"
    "UNcDJoY86X/JqPlARESYgOW8gcu0SkmXmY/edqG6IxnGjy0a59/KrLk7h6ahX5+f\r\n"
    "OETHtTgLzSjz/EMnGFwrSKZe9NOg5v+7XXKhdsUZ1hvEm83gsAC+1u7LeUztIg/E\r\n"
    "6QO8QJf4rQZ0nM97h5Il31PQhoe+iaMXzJDSCq54JZCghRz0XFImSlYiTxiE6w0X\r\n"
    "B6+rV1357Cwu7fkXep5J7lrtllwnmzx9vrDS7NovoFcCbQW9vQ9R2vhOesvGaQID\r\n"
    "AQABo4IBezCCAXcwggFzBgNVHREEggFqMIIBZoKCAT5hYWFhYWFhYWFhYWFhYWFh\r\n"
    "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhLmFh\r\n"
    "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh\r\n"
    "YWFhYWFhYWFhYWEuYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh\r\n"
    "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYS5hYWFhYWFhYWFhYWFhYWFhYWFhYWFh\r\n"
    "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhLmFhYWFhYWFh\r\n"
    "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh\r\n"
    "YWFhYWEub2hvcy5jb22CInVzYWJsZS5zYW4tZG5zbG9uZy5vcGVuaGFybW9ueS5j\r\n"
    "b20wDQYJKoZIhvcNAQELBQADggEBAKprb5ChfPApgT4Df6fS2KoxBQtIlVpdRh6Y\r\n"
    "gvQwddMcFMKpzw//RJVRlTcW4BOSuL9sQokzmkBu6GVrZraB4vxSr28YE31hg8FO\r\n"
    "yoWVtWIXxn4w5RcJlrQl2SOKikCtFaxOCmozktK6PRZWLore3adUOR/vs4lWuh5N\r\n"
    "0g9LEf5FhS3gd/pq+aFQtJcd7MeDz6jz4Tk0ZJjUMLbftwHFOhUh8VH5TgfJt6mm\r\n"
    "pGmybFOGU0/FN+G84zjHx7E+JMuZwz2X07cz0is3B5pi1CafiHBFRhsUVnSyteyM\r\n"
    "uyPLs8yJX5yXOs9xf6ipGyXM1I+l3j6jAlLt3rdXAK9BP8Pxej0=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: IP:2001:db8::1 */
static char g_sanCertIpV6[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICtDCCAZygAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NTZaFw00NjExMjYxNDI4NTZaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0l/KsxeNT4CDxwGSMmZYyjSN\r\n"
    "mwOaAeRB/CAhj4bcQfBxsWdb8hZ+X76k59yAYaoVrajRkYr+lFaWTrL8gxzrJgMD\r\n"
    "rypbr7dO0WycgA8wXr12zcX/FXAG97aPLHa3e27/+BfNQDWgR4G88A+TFLG5fP7B\r\n"
    "R1i4goprqw3Lhse6B6KdLPBEZTTc/0V3tXc5P0NbX0xjyAbx56E4y+r/muX2blvI\r\n"
    "TooN5Xmaiyzz4OkE5UasoZ4rjXRe8pwlRhS+NXuKQ+AnssvlxqVeapS2zcaUOPBK\r\n"
    "ul7pPK2P8Y18Nn2BHTYtCTquDO0pEq2cMlZVc9FcKXEuKVC6s3RllOi3whKICQID\r\n"
    "AQABox8wHTAbBgNVHREEFDAShxAgAQ24AAAAAAAAAAAAAAABMA0GCSqGSIb3DQEB\r\n"
    "CwUAA4IBAQCxH+2s4+gUPO76fUFlKkXK4faDEUF90xUyHJfzwWpfv+qMH+zqQgK/\r\n"
    "CLXNfH2Zza1M3urlWKQtOrzwBSyqf92rSEbSowvKgFhXxq4VujOc+bWC6/mp9fzn\r\n"
    "H9vM1Lh3OCCBvwm6igXyQZijGrjuptZHs4oXDR25RHAvjh4HMe8zrmQvViMhOaOm\r\n"
    "Hzb4vNfEzOUE/BpYFHe2W/nbrhKohEfCyX1nOqumHtMgg9SE0/FFgKYrCzOFhUAr\r\n"
    "BGZrnQ01ItgUgbwL932ARIanXLjystFh7GOwRHWd0e5nQ04QqEyd91O7Q1HC/zMs\r\n"
    "7Q+WOByzm2SQlHkLMr5DJe17Cjru3QSD\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: masked IPv4 (8-byte address+netmask, no text form) */
static char g_sanCertIpMasked[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICrDCCAZSgAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NTZaFw00NjExMjYxNDI4NTZaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApv0yLioyG/YSXIl0Y8jjXvQQ\r\n"
    "w4lIHbskoD60ikROWozdPRs6MMZj6ZUbWRx+pnHUeAPHKh3d53ZZlSPsEnwfdIjh\r\n"
    "8HeBrRYD45l4jPg77Nz1oVrK8nCOjp2+wS4S3MJsMGDvnrx/Do82sslDNmhWqpAn\r\n"
    "YSDgKdv1UB07+FYcJ4oqi1+XNU+oE7NpskP4UtiUnfqtV+knjLTHotgLpHsAgwsz\r\n"
    "XeBnpjOFqeBNbm8h1sz+ZxpCHWxBdcYMw7II8ZFDZy5iE6dsGuAiX3XrmuvWO4JU\r\n"
    "kvDaYdocfosgHSTWVjRXsNlkCY0emqEMg4q/iTJB60TjSRt/klWF6TLQLBe22QID\r\n"
    "AQABoxcwFTATBgNVHREEDDAKhwjAqGQA////ADANBgkqhkiG9w0BAQsFAAOCAQEA\r\n"
    "JPw2cCbhqPLw0TNSd4BwlSk1LqoSgoZ6XT1WtfKzF2UMTH9QFGg847feXsH8DHVO\r\n"
    "hsxGOlvKpprF1UxjIZsclrL/VToNZjHTdbJyQQhi3otW9GxkBJmnwhxaOjfL1d93\r\n"
    "Enj9+xyKAHkJIDtlereALWzYsPnKOGYgSHAOQiKSclQ18f4QUHSChm66wu40slZT\r\n"
    "DJZkq9O8WPzWHBNvE5QnzTGL2ccD55ETMuMWUOiyD/R/KdTiFs3HatehMh3aIevu\r\n"
    "Ik55+7B7/phmnkZNTOPm8e+e38yqmW3q+j2BMNNvoYSjoOinCssZS9x0qOkd3+GI\r\n"
    "xXYeE1oSNs7ffueswg8AjQ==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: empty directoryName (no RDNs, no printable form) */
static char g_sanCertDirNameEmpty[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICpjCCAY6gAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NTZaFw00NjExMjYxNDI4NTZaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyBMcU7p1HRBdGQowmU5cWMy1\r\n"
    "Ig6oE86LjrJcln65kMDHrJ/SQLnVftSsEohTb2daFrG2O/p9Tk1Cx/9Ho/ZX9g/A\r\n"
    "obHo+lcVgmN7JM5EziPFHZ2khDESDMYp3ADUDHWAYkFfOnSs9HYD5ooQIREle8L6\r\n"
    "WDT+aK2lCDxb6Nnsj9j8h+FPet7CWmS95aYCqFmkQmSFEOs++pPM2xbso1heUTTJ\r\n"
    "RqE/PwhBiyK6PD8GDZezyDX2Wdlbe63rEvuX68fdCM5AnaafwVPDE4NG+wPWT5Ha\r\n"
    "TKQKo6UD1Tform2mZpq0ZGgE/SHcTZTWGewBcXiYV3j4H/iSQRiezDVFKZVIpwID\r\n"
    "AQABoxEwDzANBgNVHREEBjAEpAIwADANBgkqhkiG9w0BAQsFAAOCAQEABVjwc83y\r\n"
    "bLKFhHrHVwBlBMaKIrN98FFcPdn+mjkDV7Zx0dguZ5p8mO2cqfDWA1QutVjdvPVt\r\n"
    "E03u6gzpk2SZcGMycX7j10QD5e2mML6iMQNUqAvz/lYMxdv7liWRFbJAsrnM8pab\r\n"
    "3gYJkNsr/VL5mDCOTR0VwVEigsv8Kspq0heON0zwUKMyxcJL6VRb+6jik7RDZ/Hv\r\n"
    "TmtwOwh41X2ZonLJGx725DprELbcZlViNx6E60wJCY4vxGIQyVfXLCh8rYi4xMx/\r\n"
    "MYtiT05djmkLHxonB14ucDZpZEHlEx1Y6fJyEMpGHZOTPo7D/Ktwp2XSF38fRuNj\r\n"
    "KtgLbWyRwfUTYg==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: dirName(O=270 chars, longer than NAME_MAX_SIZE)
 * then DNS:usable.san-dirnamelong.openharmony.com */
static char g_sanCertDirNameTooLong[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIID+zCCAuOgAwIBAgIBAjANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDIwMTI2MTdaFw00NjExMjcwMTI2MTdaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu6Jj1fFbu5mB3Hs6/vE+GrVg\r\n"
    "Fr/FhRbAQQj9y2QwxDOsHrAkjQUlGpoGq+7S8KlstV+7kkmQKG4jfzmSNOjMqxhc\r\n"
    "39lFaqeuLvCPpNq3xuzaKX1o9s+k7KgkwTptE0OivhijJnoto9TW9rmfboePgToO\r\n"
    "QNismB1RRrI3Ii3+Nd/W7eo6t4dYn0MvO3x8ZQw40dMDfmFYBnLloID6AGgjw85W\r\n"
    "e47ALpjg7/ktwQNId0QeT1LzOdlTJgLG9/FoTBaxT94G2Jwsq2oj/cFtoG32Dt0c\r\n"
    "IfTYkd7q1NW8DjfTf4yWLb65vYprxFZtKY3xmd0M8L2Kv111ko6tTjeYlHQcjQID\r\n"
    "AQABo4IBZDCCAWAwggFcBgNVHREEggFTMIIBT6SCASMwggEfMYIBGzCCARcGA1UE\r\n"
    "CgyCAQ5vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb2+CJnVzYWJsZS5zYW4t\r\n"
    "ZGlybmFtZWxvbmcub3Blbmhhcm1vbnkuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQBf\r\n"
    "k0q+Wky5pxgM5/gEd0O+lALQDystltdZ+x81OdjPdsk2ojlCWTLu9pAlEJubnAY3\r\n"
    "4VZVahl8W4Ot/f/St2NbsTF4vckCGi7DtKLYCOARqmRjzR9H6+yOAmh1+MHdA/Ou\r\n"
    "v5/RYKtLLLd9ANluwtPDHO4o+k2oB5rRluaHxIAuSyc7qja9+vSPHx2GxXq2giZk\r\n"
    "yXg3Ru8X+MlirOfLqbC11hhXtqtgmCQNDl5T30KtDY2INNx7vYZSjgkSzwZjfK65\r\n"
    "na1/jCQgfQm6NtGxB7ZHmtLuaRvYlHUSLXcSbEQOvRBcv/j+2OgXlK1yOpfRaFyk\r\n"
    "xKqaqF7/mgvBheCAYzwT\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: registeredID with a 291-char dotted text (longer than NAME_MAX_SIZE) */
static char g_sanCertRidHuge[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDMTCCAhmgAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NTdaFw00NjExMjYxNDI4NTdaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoLqmoZNnRKhg0CBTgJfAz/Cj\r\n"
    "N3UMVutPDyWvk6aHhW3r5PCngPGCEprnUSzS/YpuVUSM6bVO1kE8rtuZsk8vYOIA\r\n"
    "0lQagRn7Danqh7LRAg73e9WaG9u9uDBsNGLYGGGHvNowwEoWq9P3eGqYjJwq7Qsz\r\n"
    "ppAbrZHmBB0xFQLeyUr34K02jOqXprt+pQg6Ru1wStUUjyrgGCfrN1nACir9EzHo\r\n"
    "E58zDlLy2x2Bntk6t6jlZ7IpW8+3UYqUlzBIC0uJcFHyXEbvqGfSrj7ZW4SxDVk+\r\n"
    "SapDlSOU79I610+141jXHyaEqitmlwVt2aBRcPFbI7PefeKpjMU58rhffpU1lQID\r\n"
    "AQABo4GbMIGYMIGVBgNVHREEgY0wgYqIgYcqhkiG9w0BAQsBAoZIhvcNAQKGSIb3\r\n"
    "DQEChkiG9w0BAoZIhvcNAQKGSIb3DQEChkiG9w0BAoZIhvcNAQKGSIb3DQEChkiG\r\n"
    "9w0BAoZIhvcNAQKGSIb3DQEChkiG9w0BAoZIhvcNAQKGSIb3DQEChkiG9w0BAoZI\r\n"
    "hvcNAQKGSIb3DQEChkiG9w0wDQYJKoZIhvcNAQELBQADggEBAILPS0kikiDbGE7q\r\n"
    "nEj+q8XEGdIYeSdxwPGLvXlb8fkxQGBDbgwebP+uQEyy90OOZsf/l+g1W66E4L3c\r\n"
    "ScJwEPwSpXuQxJx2yAZ4j7ELQMlg0TZGqCZFlGu9LghYVUDgDmEFUEraQX5KKShI\r\n"
    "BJSWzKo0/kDT7FeAEzPBoG2isKvGihe8ZZ+u0SRMQIpH87ULePEXz5avpKYD8Jc3\r\n"
    "DhPynYPh3sN8JZ2QzXdnt+lbAq2HC93FHPw9GEDnApDnEjcn0tl1w1XYcFWk95Rv\r\n"
    "wZ7RmJKn6g1Rpe+VSo4H+K8IurYb0DgWuP4NfkIqtlLByu0xWYmv013jKbkck6Vt\r\n"
    "VuXIJPI=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: otherName(NUMERICSTRING): 123456789 */
static char g_sanCertOtherNumeric[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICtzCCAZ+gAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NTdaFw00NjExMjYxNDI4NTdaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA6VIb8KOEXi9/DaZkvNeyyuEl\r\n"
    "B04hGN8XFmGxBPNnnzZ6Udi0cTvVJMwoFv4ZRG7BjBWLl1qj9KT/GuU3uv74eCdC\r\n"
    "ne6c5P54jBIr1l03CuhuORX8WLj6V4KtTGc5t71KsN4XHLL34pvJmTAMNTG15/SO\r\n"
    "IY/0cmHdepy/nY9DMp18/bGMgYF2LZbQp21uEFKB9fjzHM6KVKkW8QiX5rbb3Rzx\r\n"
    "nkuiQ/v/aT6uM5OQ87U9UaMePNsNWeQBOhL0fWVVxWcqLYU9xtwdvvkxTiuyiW23\r\n"
    "olKU1m3lbwSePrIfzG9eZ0GY9sJP+TjeKqYrZhropp4nkbmmST144b6mqbPdtQID\r\n"
    "AQABoyIwIDAeBgNVHREEFzAVoBMGBCoDBAWgCxIJMTIzNDU2Nzg5MA0GCSqGSIb3\r\n"
    "DQEBCwUAA4IBAQDSOwwk718UFHF4yTFDmsXhSPfh9E0L4yhnxPw5C4mGbd0H2a0t\r\n"
    "m908ANIMv3dMYThIXX+aS0ERcsJ42hiR0Nv61qGqdJMYeYY1F+zcD7Umy98HVf7x\r\n"
    "AftOqCa+DPyH8lOpECvV3UXzbKk8W16BPrblB38uaiBLHIUgCRcOQ0sEcxOC8ESg\r\n"
    "O3+7dsfZcDtnE3u2NCe5B04aRTTv0Yf10lprK9vYckQ6+3dmCe3ApRVwiT8mjc9+\r\n"
    "fKrsBEvBnnJrL1KMnANGpWE2QpAKEpNBIdM2WKsZ5S0QBbZwNQhjxOqOFFCI0iUd\r\n"
    "q84OzzLWzYLOqC9MoxyWoBQOeg3k9CX+hp/y\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: otherName(PRINTABLESTRING): printable@other.openharmony.com */
static char g_sanCertOtherPrintable[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICzTCCAbWgAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NThaFw00NjExMjYxNDI4NThaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuJUDpUNozeI9WhuOIZrnyr8t\r\n"
    "T/qaueTLTyQ6P/kFizbehnK2D2iA2iENX8KEtXN9dcDTPL+nEVkcOqbdNBoU/sn1\r\n"
    "30OSLpOHOUyKmLLqASLLBCg2q3T3Xwd2iYSOfi0l3H5KAD8aebsSX09/KkGxxuo1\r\n"
    "ooTmSdYRoxQYpDiJTbsrTR45OOmzGB4JmdIFHMiseUx1Rv+xYprS+bJmzlF7+Psz\r\n"
    "nib9R9kO8juAaYlIjIcvHzzXYq/w2G499g2Q5b62uXFN1Awic5ApgPKo11lCslKM\r\n"
    "MUQaM6wfMXB3VAmB5UGt4V45cDXh2waVzNZSMvlYyEQOn10ExS+v73OS0JNSgwID\r\n"
    "AQABozgwNjA0BgNVHREELTAroCkGBCoDBAWgIRMfcHJpbnRhYmxlQG90aGVyLm9w\r\n"
    "ZW5oYXJtb255LmNvbTANBgkqhkiG9w0BAQsFAAOCAQEABrfWfqkA3JlAbV7maP5F\r\n"
    "UAMNug+WZDWqLH6mZkpOgv/Bi4pdEOQVeJ0KYlWg36Uc0Riz0fRc5MLXF3F9zlOh\r\n"
    "afPNGzLQdQ+JTrSARde7tbGNugL+5IxHyycas7PgrPBCPcOiJhZUOtISLOxKWBPP\r\n"
    "A3IBnzYoYkF+9mtEWtZSO2MEmhlJ2X54jKeG9V1s31FeD+byUY/64SmS3anlLEES\r\n"
    "y8lhvM5qluXy2MJ3h9B2O2kDYYWV6R6TiRiPt4S8MRz7j7aSxTRvK5HhEqg1wEAN\r\n"
    "/NzDy0SDAUbjs455XeqxCmh3tfslFw8z0tsJAepntNTjd9du4D/YBzPxgreNicGc\r\n"
    "OA==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: otherName(T61String): teletex@other.openharmony.com */
static char g_sanCertOtherTeletex[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICyzCCAbOgAwIBAgIBAjANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDIwMTI2MThaFw00NjExMjcwMTI2MThaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAscV5Mhz5ybRjxbTQ0yYaLI4a\r\n"
    "0fBQuLiiNbx/1mUy3sd/cvijskmyq0h08DvlTfumIo2Gf1bM0nEA49MblW57D4PF\r\n"
    "tLLgkgnNKktb3tP9cVUvQxUaDCkJIlHRvGdYMLcA4yu9QgBBLZb4UhusLjMBOkFz\r\n"
    "c4JjreR/oaniSWlIsHNmJX+N6a/mGQJ+Y0UdNSnwo+XM0FZ9neAlJDkiMLvAikfN\r\n"
    "yTWgD8jyIGFDlBSmlathdxTRPOip/ktqnO7UN/ISkwSj+oSHvypy05aRTkzxAxRa\r\n"
    "MNgovfNmQxgds9OpHl7rRe4KIoJwDtlem/triPVsSf0hxk3yXUIkfeAEHMSOhQID\r\n"
    "AQABozYwNDAyBgNVHREEKzApoCcGBCoDBAWgHxQddGVsZXRleEBvdGhlci5vcGVu\r\n"
    "aGFybW9ueS5jb20wDQYJKoZIhvcNAQELBQADggEBAFHkzauUXs98bOMQFzPR0VqG\r\n"
    "+S81b8DwOFW5Xu8FxGvYZCO0BP11tNpuwzjDLTibTrMNDosFNajJYdIajxCYNvya\r\n"
    "sOUrQfhWLy0SGZpoypchX9SdRyogbEn+DWZ2QgiMxoCrsnkllMVvFIC4pDaBBYt/\r\n"
    "pmYv0cX5992xIzifGEKGGZhIpI0TfqXgiZPT5fJVF7j52LLQi/Q4GEUkWjkxbS4+\r\n"
    "om5QNGsVW2vDrRReq6BGDsYg/gk4DpEwC3IAhf37KwoBeWNmvoT0BK01AY3wmMx9\r\n"
    "uH8LXEK3EYjGh3KLj9KGzbSypVqbUGhZiYXwcOsXfZjWINfGvR3If3JIiEM0EYg=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: otherName(IA5String): ia5@other.openharmony.com */
static char g_sanCertOtherIa5[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICxzCCAa+gAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NThaFw00NjExMjYxNDI4NThaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtbkqEybU3uHbLBXoSVGFLUoq\r\n"
    "EyzCR1UOQMK2yr+wzO8dEdVilG9hWq9vSCSuLBKZsi6ijTwOmLFQqLDgXQIRrcJs\r\n"
    "6f//PVBMfRPFqxIPOzUk7WARPvhwH/zNGHOTbMklYFCe6D7o6ycCawnjp56tSSSv\r\n"
    "/rrLHTtchjodrfJBU/wfq/Weg3ZbRc0d1hUAQ+AzcGfTXTfct3ttKCN81u9B9Eeo\r\n"
    "2TUaunm6vW655BGV01ed9MTsmMlSLX9D6CSlsd0BHUkueJ6NdORqVa0ufJ4EfuEu\r\n"
    "FtexAoLLeWjbf63XOSrJ2GLT0N8MGfRWCCcP+I67tb6g4pMtztWLickvicrQiQID\r\n"
    "AQABozIwMDAuBgNVHREEJzAloCMGBCoDBAWgGxYZaWE1QG90aGVyLm9wZW5oYXJt\r\n"
    "b255LmNvbTANBgkqhkiG9w0BAQsFAAOCAQEAitZGwTikAqtu/fnkV0cAUaStf0Sp\r\n"
    "S29hFjZyiuKKtDgHOtLe6uwQLkpGJQyN+SxgbgQcuFP4RSObyKKJ2eXentZ1DlmE\r\n"
    "jD+tbWriXqCKs54yRCodXwkjTpQItrRt2bC5LI8CwX6OtfF0kbxI3stPNUQbHAmE\r\n"
    "PSQlQA88p5Y7eDgSKIGOQuoCSqMptDqliFUigCT/B7WfDl6nULaq/QODl/b8+a7g\r\n"
    "svxflXC0b2DSaOJggG68BkdSa81YKSKf8pzv2zGVd5/oQASw3I9K3GN+79/uoPjW\r\n"
    "XeMXxaHEVB6+r097hkubpiXqRicfZqCdV5L70U3rPKIxnxn19+ts3slqdg==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: otherName(VISIBLEString): visible@other.openharmony.com */
static char g_sanCertOtherVisible[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICyzCCAbOgAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NThaFw00NjExMjYxNDI4NThaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4DVgnwWdVkyTILXKtOu4hI/X\r\n"
    "l/gv60OExo+tDmxItMZJYdIdAhZ9vcN3gBw7K9VWDaIT01kQh0l7DtP+B3hwyCc/\r\n"
    "QXDyyhsonexEsigLI599uOC6xX/KIMx2ujY2yVj/Sh4Q1yvmhD7UAC1VtzT6anBG\r\n"
    "v3exE1ivQd8H62BvKfhG1o7/r1DS6CvcRsqoz0z98YsX4/gQZIrc1cqQSuNXzrRL\r\n"
    "VVzLdwEN3pBpaztZe1p4+fZeoUifTtOPEnasBckTj0vP+EXs1GBwUWcLwR8LSfa9\r\n"
    "dquSnKLBpBU/hKj8qlafMoan0bVw21d08EwrtJE8UMUVJiiWlHIQm2bEDJFSSQID\r\n"
    "AQABozYwNDAyBgNVHREEKzApoCcGBCoDBAWgHxoddmlzaWJsZUBvdGhlci5vcGVu\r\n"
    "aGFybW9ueS5jb20wDQYJKoZIhvcNAQELBQADggEBAGFLB1Dev4D1jwn38ek9g+aN\r\n"
    "0HRj2/LwdpzEq/WxrKzjSxkHyZWCzt2PHD1n/4iSDubNkGAq1LhVrR9gPyCypAuF\r\n"
    "tZgVM/YBCTOVNNOP7ImEZ733ezGCwpodtICj5CvrVrvSDmzH5I17M5IvJr28Tgir\r\n"
    "OyyEeAwWcc01E/sIOvkRqvrnQK/Q6wjnIy7gSglamnHNgI4ODjZR+mSbSaQSLkQv\r\n"
    "cuvqIHIPs9rLyLI8qI9qec2KHK051dFoBFO0D/1YPYs8SgQAsek0oMKUpR79fDtD\r\n"
    "XMZL7NURAotHAkEeriIfnm/7f+Ecl4l72RnmKLSeVV1/EnId5sgdh0xsTeOHCUY=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: otherName(BMPString): bmp@other.openharmony.com */
static char g_sanCertOtherBmp[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIC4DCCAcigAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDQxMTRaFw00NjExMjYxNDQxMTRaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwixd9AQe3WQe+uoV4WTTDiEz\r\n"
    "0hndUKGYf0rMb6htTsvtlaDEP/RG0efgsK/QYsOgLlZPUIupi8+08dBqV1rovh2J\r\n"
    "JcF/mAhqNEV3sh7lpkJxXTsRkfrpXSeHoayE6KXPwBoGoZIMpkNWPjYWL3kiEwi0\r\n"
    "WAB4/KWqm8rzrgylQPUWJjdIWxOyGQIPVzEJp+5q8Ok+qTR5IMdTbXBr4tEtohhs\r\n"
    "2Wc4sTj5qwZhZADMKYFPsT7OHnDqQCgbQnTqDiB8UzAU1njOtGEl5a+1vg3CJ8wy\r\n"
    "lqUY9WnfYymb115I8EKCA54pKV6niuE2kvhAhi8yTBjRb+6J+kqs4P6SossDTwID\r\n"
    "AQABo0swSTBHBgNVHREEQDA+oDwGBCoDBAWgNB4yAGIAbQBwAEAAbwB0AGgAZQBy\r\n"
    "AC4AbwBwAGUAbgBoAGEAcgBtAG8AbgB5AC4AYwBvAG0wDQYJKoZIhvcNAQELBQAD\r\n"
    "ggEBALWtBV6n6vhGOtR+D8Cm8srsbgnyh62choP2ac83Y9wpOhZB1kBrjM6TsH7f\r\n"
    "mon2xapLmEB4MvAWxknkIQEKVUkSh9P0UfnBWB6EOvarrKLaH5qTDshRbWkXcPuU\r\n"
    "HFhkMvcrmJHgYaQdt5v7bkrtJ0ii8tSJhwmpIEAt9POwCuggR+0nXO6TzshxAaj6\r\n"
    "jKlL4oiePbTP8HJYkBX4Sr/P6eBjyOiqOHUUeR7/zLtfeV6mqhTxWPEC+W6U+LNR\r\n"
    "tLixge0jNtFqrqM2gEzOJ4ro5WtAR4rXOpnonDVLkcCcj3rLBnbeirn+9tl8TOw2\r\n"
    "Nif5sSGFkFKeBGqOy/NhkP9tffM=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: otherName(UniversalString): universal@other.openharmony.com */
static char g_sanCertOtherUniversal[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDMDCCAhigAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDQxMTRaFw00NjExMjYxNDQxMTRaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmi5JrlH7ahnp/Hf4IZu9aDkX\r\n"
    "84PLqrZp/CBOzTSo8R4vMaYQ5Da2vbN/FgCVIogSYjwK81L/JJnJ6J5pa/srV8/p\r\n"
    "fsFsxQDsDXV/H39pu3ChAgwtCB7iWfMVM4v9sRACEDWdWJoMQ8M40uw4yOmC7AHX\r\n"
    "7jRYmKBh24PvdOmY9l5twpZqR70upvAvSI3JO3VkPHObrrjcCZcXYZ/RXzQnOFq+\r\n"
    "IYxYx+aISYMBJf8zvRPQgSeHb5xBExTPwtpNBcAvXUk4JnE53KiLf81M7WOIM+7j\r\n"
    "IQKb1Cfb+V3dran+Uf+czj9hJcR9D+bRpskO0W237duSouoOMoy9/Vt8WQ2+jQID\r\n"
    "AQABo4GaMIGXMIGUBgNVHREEgYwwgYmggYYGBCoDBAWgfhx8AAAAdQAAAG4AAABp\r\n"
    "AAAAdgAAAGUAAAByAAAAcwAAAGEAAABsAAAAQAAAAG8AAAB0AAAAaAAAAGUAAABy\r\n"
    "AAAALgAAAG8AAABwAAAAZQAAAG4AAABoAAAAYQAAAHIAAABtAAAAbwAAAG4AAAB5\r\n"
    "AAAALgAAAGMAAABvAAAAbTANBgkqhkiG9w0BAQsFAAOCAQEAEkWlJtKAg1a8pQnG\r\n"
    "G5ot+iAQcveGtk7mIXp3xa3HhbH7p9jyvY+WCCOT9rlM5tmsD1nHQP2S+s8vxZfC\r\n"
    "6yJ15Mrp7tl/2egULp5bdvwnMKq29jshHJSIyP895h5JVUGkmIhcHrxwIrbJVQS8\r\n"
    "Wifdl09aY8pc82zffPDufiRqjPWlfWse1T5pdIASH0snJ3tIPP/pRQW5J3mmoFB/\r\n"
    "0RZVEF7gTwMUfo8/ZUyVrqZRfV0rlNKkoq7zDzwJ3GsGoPdxfsxNHC5GjaqONFPZ\r\n"
    "D5sjxdjjosPld2C0TV2piDRRMylj6FkJQKhwG2J+V3SJApFiEChCOcBckY6GVc+G\r\n"
    "NK8PJQ==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN + CN(150 chars, longer than MAX_LEN_CERT_ALIAS but shorter than
 * NAME_MAX_SIZE): alias derivation fails with BUFFER_TOO_SMALL */
static char g_cnLongCert[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIID3TCCAsWgAwIBAgIBATANBgkqhkiG9w0BAQsFADCBsTELMAkGA1UEBhMCQ04x\r\n"
    "gaEwgZ4GA1UEAwyBlmNjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjYzAeFw0yNjEyMDExNTAxNDRaFw00NjExMjYxNTAx\r\n"
    "NDRaMIGxMQswCQYDVQQGEwJDTjGBoTCBngYDVQQDDIGWY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj\r\n"
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjMIIBIjANBgkq\r\n"
    "hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlj8seuqgqGc3JwV9E+owN6ZqLldbodEm\r\n"
    "yTG7PD9PtaBMx7LRlHQTOqSh3fauWOZTQ3OFlKlORdyHxwAgi35Wrk8gU1PkboNH\r\n"
    "Un986EZd6JNXbRry0sr9ghBO+eph9ajy7E1Pyhuwu8fZBs2Ea/1pqr4Z2vutEMO0\r\n"
    "2xdGruEsgsZ48EQg39liRj1zjhrz23qnjGnA9b4EbpXAtoIYnwJgtECtj+uSlV09\r\n"
    "tVYlW/+sS76/LwTVKXHngEBBK63/GuvOO5NMy3swMj/XI/YxT23YjO2bAi4aZcCP\r\n"
    "kc4CSGDs2s9KjI1c0uBhInI/mbIqQ+P5AAG1wX+T2m6jIH20Pz/tOQIDAQABMA0G\r\n"
    "CSqGSIb3DQEBCwUAA4IBAQCQP+jYWcSmWd50CCKoK8F3yWogmUzqzZXZM0mAMW7v\r\n"
    "xNvfyRqsw7tftTz5GZRJkYT6GQIgN8H2mzgOdUowaPDxobPcRWlj7QJV5dyvBOr0\r\n"
    "NSpY70bbXoZvgBwDOOjAINluBX1OAuAkHoAr6I3iCZ6Mwprc9QYWcT2qnf2jf1kh\r\n"
    "4XecY+qYeDPh2MAwxx/WL2QmRgT0bG94BRB51/n0s3qnVSd9j1rvghUwqR4veGHW\r\n"
    "TuHdfqsuGQk5Qs44GhLfjnlGdAL0f6cADJVFCXfITx65/YxPKE+7IYZE1NWnMSZR\r\n"
    "901cpV37ExFIzA9RTIVNNKTH4kjzVpfabN/5sVpGaV+A\r\n"
    "-----END CERTIFICATE-----\r\n";
/* subject: C=CN (no CN/OU/O), SAN: otherName with a malformed BMPString (lone UTF-16
 * high surrogate, no UTF-8 form) then DNS:usable.san-bmpbad.openharmony.com */
static char g_sanCertBmpBadDns[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIC0zCCAbugAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNTAxNDVaFw00NjExMjYxNTAxNDVaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvlHQ+EetZ6Fy4PZANkQckRxh\r\n"
    "fdsSP6xESGQTNaUR8EGCsP6rG3n10GGC/SG5LOuYmAjl2hAMuGWLqu+Uop6c6+Lu\r\n"
    "CuiSiicAwIBUt1Y3ykGCEiNleXAw611WN2gVXURSHoJ/FZoZP6v3iSMNZUr/L91Y\r\n"
    "u1T1EkAnbXi+fQZl+fLuyoxxeUTZqTqWKnGzDztGBjr+yBh8XY5OwP/6bCKDJeCO\r\n"
    "L3ciFLMIoOvTHCEit40nv7974ypDzShLuhc7raJYC7Ir5g35dZDF0dWnRqBVq+dH\r\n"
    "KjNpzQ3b5T6sJ4hDhdVhpmxkZFmvnxwiu5U72JiVFA5cyiva6CDArUQ7IhXSKwID\r\n"
    "AQABoz4wPDA6BgNVHREEMzAxoAwGBCoDBAWgBB4C2ACCIXVzYWJsZS5zYW4tYm1w\r\n"
    "YmFkLm9wZW5oYXJtb255LmNvbTANBgkqhkiG9w0BAQsFAAOCAQEAToA5aijWb3p5\r\n"
    "IIgavsVnkfCrUKhkJXOML+PnNpha/SGuX3VGAzuIuHlgOuPHfaMFjVD41idOwso6\r\n"
    "pYf+qlQlVstutO4oLvb73OApUxRPd3tvnrOVhwO1J5zUsXOMabV0BL3+FjmjSBb3\r\n"
    "opEmtb6KKDxad0ZFce1pdBXA9vXqgVNcV32bfwx0Eei/DjtyIlISZy51NUAPbsli\r\n"
    "wPn4457w2eeVt4wb/8dgxPTY47QXLRFTu7Kfh/O/wbOAf2Jugv2qsUF0iWQpOKC3\r\n"
    "bltqcfOPyUWYx2i1Dnl1FKVYyHRvl2o9NwsmQhvFEWPZj3TqQH4B4KgOnDTnKXCR\r\n"
    "SYQtyYatTg==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: DNS with an embedded NUL byte (ab NUL c...):
 * the alias is the text before the NUL, i.e. "ab" */
static char g_sanCertDnsEmbeddedNul[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICxTCCAa2gAwIBAgIBAjANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDMwMTA5NDVaFw00NjExMjgwMTA5NDVaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx1kkQwot2Z0bDcwoJ2xEfB8E\r\n"
    "oCEbyOg3+gjy3OKlC+WIRxD1PI/JgSi+eLKRuNVgo+PQ/UKAvQutWmnEkSyh46HF\r\n"
    "8dfxque8lhEJnoNiBvi1x3Qz2x6i/lvywO/hoy2t8poVK4ugd7vqPMj133UJJOH2\r\n"
    "P+XrXyI0en6T3UhQGnta6MytS6U5QwHFp6q6AY4ssouggpQyWnc1ACrHcON8LVoB\r\n"
    "nhNWCxaY8FDnFTj5gK85WOCnmpo7OsysQyZNzIlB8wK/p57aZO49tdiqOc/a8bXV\r\n"
    "/KjOUhttKd2LS+6bC6MVtAfbFqS0sBCo9NLtE8QdxfvXHAOaXYfYpa37N/WUpwID\r\n"
    "AQABozAwLjAsBgNVHREEJTAjgiFhYgBjLmVtYmVkZGVkLW51bC5vcGVuaGFybW9u\r\n"
    "eS5jb20wDQYJKoZIhvcNAQELBQADggEBAGpSzvbkgJdEfpYx8VZLM7b8LaGoYul/\r\n"
    "t7A0cq1naThbOX5aPHtoXhdEZjEyNcN67CwGOl9wdht2+kTjkUCickqFBUPNQEp3\r\n"
    "SvK8uxBNYdBBjcVLCSkmxV5nxebrn5YGMpEd+9tWBjBlRlDYSdzycIguN0xcLNDn\r\n"
    "jrqTCmeqFHiL/k6EmSm0IuoGdp3b/ifismWPLYpNAdx0p1/Yad2FvaEwg+cqBCrV\r\n"
    "N+e7TQSQkzC/JD5EsVMooZ4++0hSOfGBEBl/da8jKasof7N5K2kQEmh1j+GWFGxZ\r\n"
    "6IGb6Ul4t2B/y1+NaWJbb6v7LXm/fly8ukC5NUlO5IiBfouvbiGsCog=\r\n"
    "-----END CERTIFICATE-----\r\n";


#endif /* CM_CERT_DATA_SAN_BOUNDARY_H */
