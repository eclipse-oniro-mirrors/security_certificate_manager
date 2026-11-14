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

#ifndef CM_CERT_DATA_SAN_H
#define CM_CERT_DATA_SAN_H

/* subject: C=CN (no CN/OU/O), SAN: DNS:ca.san-dns.openharmony.com */
static char g_sanCertDns[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDIjCCAgqgAwIBAgIUZ8Nb4bWf+sN8IlbGqkfp8Fahdc4wDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMTE0MDY0NjIyWhcNNDYxMTA5MDY0NjIy\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "ANzM5KVVHMNqcr+TE99UZcDDnzUfghkZxh7zN56WRRbO02XczSTjJXeMEtpWFHTu\r\n"
    "Y7tc6a/SroWgIUH8smXbZakr5v0nphWRXmetwNf8fPXlTeM7+/CGpFv9d3l8slGa\r\n"
    "lsSEr/QNPWkH3lbtBHA6OyhWuGrENdrBeC/wx51DEyUvlrpZ1OjRgBHTHnaKVtch\r\n"
    "kMCZZYze4/hUjFE1YKbU1MTze0MwA1A5MP61VsmZZ9R9af25RMMD1asdFuc8BuBS\r\n"
    "PZNx/lRSfXSa7FcJGNRVAGJU457gJ2xgpu0OtNirgbXl5Qxvh0uUIF7M0h+8BE5t\r\n"
    "/OSSBvRRC39JSJZtkMsgFYECAwEAAaN6MHgwHQYDVR0OBBYEFGQ7ufmAA4gWEdji\r\n"
    "yImGZosk5JBrMB8GA1UdIwQYMBaAFGQ7ufmAA4gWEdjiyImGZosk5JBrMA8GA1Ud\r\n"
    "EwEB/wQFMAMBAf8wJQYDVR0RBB4wHIIaY2Euc2FuLWRucy5vcGVuaGFybW9ueS5j\r\n"
    "b20wDQYJKoZIhvcNAQELBQADggEBAIDGa3nCXBPLuQo3V0M1JSgKqpBHZu8zBGhn\r\n"
    "h2vGda5UJsUR87HhHY+mHJfBlPOlcNNJXF6++cfppTZj/1LbOjmjhgJTfd/AgnBS\r\n"
    "eLwxaMRW6HTl2sDAycUYMvu5aVjJHLmRVOIJ9jXLhmi+Fqxq2g3yFMZTB/fq515R\r\n"
    "FfULeHKT82OtLYgxXAgKiAZnGPkXI9Mm47aA9N89uoUHBLnzqfgtY0rLVLl2vKoc\r\n"
    "vG+JO9yDwbrLGBmO3Lc6bGQmT8gcHTUIuSeqH/ISyRJI/EBB6UVCpJgJ7PXZ+4P9\r\n"
    "XcVDJW06y6tfd58B2kGelE45ZN+srQH8esK/3zN3mAgGsk3czGc=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: email:admin@san-email.openharmony.com */
static char g_sanCertEmail[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDJzCCAg+gAwIBAgIUeBNcbg+8dgeakV6dzpGt2O/1VrgwDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMTE0MDY0NjIyWhcNNDYxMTA5MDY0NjIy\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "ALfmwV+PuvtIIOC/O1t+1ZJQL5RDgk0Fv7h33Q/KFt+m6O0FydwIfxA3K7uEQstb\r\n"
    "PyagUXuC1+6SyhDTGby95SguFlBRCsKFf5AHiFWI6dqolTyga2hW5PSpLyJLEjXc\r\n"
    "hTVaYhIozeg69mjVJDSGMC7Mw9xXvGIYAxJlv+fRtSEE7pAb9Lo8dvIDhfZ6c7W0\r\n"
    "Pzi2iyItkY1wyG04cHAHsl5d2Xi1AQhN3DASTFl+sceUX7ibob0kky/Im8BpHdxd\r\n"
    "BZnCod3qTPRX/gXDEH/O/AWuPfUFzom6wnXd1WJ/KnedqC7E9abLy+GNLiUy5dvv\r\n"
    "G6OXW1ayTtDeHCqf2AAo4lcCAwEAAaN/MH0wHQYDVR0OBBYEFEk5z11PveUjX6mt\r\n"
    "zbI3hYMwOXqIMB8GA1UdIwQYMBaAFEk5z11PveUjX6mtzbI3hYMwOXqIMA8GA1Ud\r\n"
    "EwEB/wQFMAMBAf8wKgYDVR0RBCMwIYEfYWRtaW5Ac2FuLWVtYWlsLm9wZW5oYXJt\r\n"
    "b255LmNvbTANBgkqhkiG9w0BAQsFAAOCAQEAIYfTawsuktoVFgRcPpBCYoFv6rwg\r\n"
    "H1gBWV7WLCRcIoddPqBOQAxNjPpny0yf/+k3Bedv2U7ipJblhyYJBFBRUzh+AVx5\r\n"
    "NF33X+9Lf0sj9rggGSlMctG9PPoWMFjKwr9NlydVFIUnb6DZjMvx4oME7YcNvxyG\r\n"
    "Eap3tOQyk/9Xh2BC3BQ8Frbzico466rnh7OfyQl7igaG7LS/7pbUGORfa4GLJLkt\r\n"
    "M0m0WT6NGDGNs4sLjEqAnAo/u/zOstY4Kah0APK9CaIwZRLOwARaK5IT6vZxBbl+\r\n"
    "rb/PsBTCDqeQcaR6HRi8OwlEvCNIb/IHdWRG/bYyPjsY+eXLkO4qQ4O/2w==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: URI:https://ca.san-uri.openharmony.com */
static char g_sanCertUri[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDLDCCAhSgAwIBAgIUHGOyIGwmIR771rMjNSO97KvNd/swDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMTE0MDY0NjIyWhcNNDYxMTA5MDY0NjIy\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "APGejdFI6azxMEEz7tLfMBZJsMtBa7op8HkFZe7VKxYaRPfox4+ML2d12iZt5HsA\r\n"
    "IfpWOvF0PJWvZNb5MdG5+XRFrqzkioIHDpx1+nL+UHCRIM96T16U/GwczW8IEcR3\r\n"
    "WRuXUwSpChXFotTioQoCfGgOY+BZt68vnXb7hTgEV2IilYa3sskSY9s1gUpM3LH8\r\n"
    "LtmD0y5nAofXgsBLdk99nHonLWbkvp/BVomTSkVQI27Gl5cDUqPd4o3UaTsxIIJA\r\n"
    "DvACL1X9Xyv4pb7vrcAdJNI19d06T3BBcHAbmTl0mV+5eciZCpnGsjyF5gRvfahW\r\n"
    "5Hq7UCl9Ykh3f3nsuRZOIgMCAwEAAaOBgzCBgDAdBgNVHQ4EFgQUkSEz/M7rvqZT\r\n"
    "bRPng0IikRd2IeAwHwYDVR0jBBgwFoAUkSEz/M7rvqZTbRPng0IikRd2IeAwDwYD\r\n"
    "VR0TAQH/BAUwAwEB/zAtBgNVHREEJjAkhiJodHRwczovL2NhLnNhbi11cmkub3Bl\r\n"
    "bmhhcm1vbnkuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQCmmJp/EmH8/RRUqfKURuOQ\r\n"
    "HXlfXU0fj8c59PipoDKc4PLBbK6Dk23nSsRc8cxrw2fbiFOY6+muXZRmKZX2JCb/\r\n"
    "ATAYaApx6WO0rFans9iwHDqHQqVEWJoBU1Og5TS8r++2h2ym14jOE2h5ixw3CdJs\r\n"
    "c1yVrsTzgtpkmi+8Ng/zP/Pbk05VcHSMvnqVK3z67nqXAJNCkLVz+anAJzlPutJx\r\n"
    "6C+1jjKV9jaw9mnLpShPhfoFkM4QnWtvQT7WOwl33E8tq5Xldf1DviwdFjv4W9Ka\r\n"
    "m6WGugwujqwtTXi6ki1ASd69yPUMXBR5LBMj78oduTjAt1WyKIrBZxZS/aP/WGOQ\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: IP:192.168.10.1 */
static char g_sanCertIp[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDDDCCAfSgAwIBAgIUSUD/fCDU/YqCwB5mIgf4GbHaVAwwDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMTE0MDY0NjIyWhcNNDYxMTA5MDY0NjIy\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "AO41uliNSr7OJ5PCDbmhuBdDJcF2tLdUlzILwIspQ2UdX4mIULlosoLiBujQW1Rd\r\n"
    "dp/1wJ8Aasuh+eRYCNQiXVnd3ycfgxe+M56KKlWqBeF2T85zqRNUJ5c5QtEMU6XF\r\n"
    "3v+BfWB7oQAt24rymRXo0hDizMg6Nf8E+jrLZ6tfkEWtJKzrw/QbZ1aCR7URzaL3\r\n"
    "6rGQRSOVvqUtjM8PhkHHQaOOg0yDGrTrlmWR99PPDC0whQ2SRTspQhNf0OSXAiZ3\r\n"
    "kKq4ryNKSghTHOAYFu/jshp1Mv1/9XW7pWBkL258lq7SCDoLE9c53SrtIVS7GhbY\r\n"
    "wn6g5fBx+f35eg4qytSJv6kCAwEAAaNkMGIwHQYDVR0OBBYEFNZxlpXZAFOAFl4k\r\n"
    "d915mKc3p8bsMB8GA1UdIwQYMBaAFNZxlpXZAFOAFl4kd915mKc3p8bsMA8GA1Ud\r\n"
    "EwEB/wQFMAMBAf8wDwYDVR0RBAgwBocEwKgKATANBgkqhkiG9w0BAQsFAAOCAQEA\r\n"
    "voM2MXSEqPLyupyvhA1V7zRxlNF2J0pHZH0HPhsdF277dsGXUr1O+yWDKEfwhhFA\r\n"
    "bYoFzZ5noDfp1Fj+svwn340DhjdH9k3hPIEZ8SDTPrP2+ykH3HJeE9CfCyhd9gSC\r\n"
    "tfqH1kWBjfg9ixcAA9a6M1h6otGmqtLh1IAXNHwcwshZvB3Rdzf3HQYL9t25VPco\r\n"
    "zVIEkHoKMutnGZ9h4RqL7+dMB4lGXCi8S8/yUMXRgVv2/UvJkseuj4kVdM7IPlco\r\n"
    "I7dxklZB9CpxDXldTR3P+zvpUdHReE7DVRsxt91K2dIbXSznFZlAREaD8zmlJH/R\r\n"
    "Egfx7JeAMAqD8bcbVRiD5w==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), no SAN extension */
static char g_sanCertNone[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIC+zCCAeOgAwIBAgIUS3WENFobXgQLeGGSU5aHQkdeZhswDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMTE0MDY0NjIyWhcNNDYxMTA5MDY0NjIy\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "AMiyXHlynHF7O///t26zfa+Btsm+eReYsReySQTxCtZmThtrIi7Wpqh/WVn/PI4c\r\n"
    "E/RgJF8uuKQTghWWIVuPnLvao4jdlitgJ/Q27vtxsuatoWI//nnYrCCzVd9jYGKh\r\n"
    "z8Qt6DADneHZ/XOow+oANCSBEU0RvzigwfwWnlh+eFaL+ZO8FX6TbmKQRemd67GV\r\n"
    "s9Jlv8n1t8AWyBWAtq9IGn2rtHTh+Y9A3Qsp3FKtGhMUW+0EIuPuSEIMfGJQntHj\r\n"
    "R8l4so9JvMMAhprQm+54Fd7FD8ZKwIg7eD68PI+RjZWyHVrZa7snQ/3w7C/4qJOn\r\n"
    "VbxzhXhBPnDfGhFCCLY7kccCAwEAAaNTMFEwHQYDVR0OBBYEFHEvBzB2fyJgh88m\r\n"
    "Z4G6wY90IHpnMB8GA1UdIwQYMBaAFHEvBzB2fyJgh88mZ4G6wY90IHpnMA8GA1Ud\r\n"
    "EwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAHLMXec51GzX7hboqxQIjyzl\r\n"
    "KyEGu4/CqtLg+JuLNZEh6coDjKJJgywc0qJtq0CIrzCW97h2CkKwSKcqDmerUhSl\r\n"
    "xCQF0uKr1dDtJ0aBRKIhiocq7IcnRTsfpXUBb2Tyo1Ux8h4TpamIPQK1ysJ2O30V\r\n"
    "AU8AHcpu1PFb4yn28tWZPtC6+JTGAyhYenPuz5H4wTVFWfiKb9o/ITPbODGjDgB8\r\n"
    "hYP6jucj0oXvJIDh42w+WGH/ESrFFy6RM9XHMMi2gpyg7zYoBwy5NDPr02ff9q3j\r\n"
    "xc8aB5p7KVl3H+rjpq2sS6gV9v1wnFXTdw7JlvL+B/pPPo8yqhHzAk3FfBH0ggQ=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: O=OpenHarmony Org Only (no CN/OU), no SAN extension */
static char g_ouOnlyCert[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDHzCCAgegAwIBAgIUeZyHSMdxHV3H5/+78LXqHS4FI8AwDQYJKoZIhvcNAQEL\r\n"
    "BQAwHzEdMBsGA1UECgwUT3Blbkhhcm1vbnkgT3JnIE9ubHkwHhcNMjYxMTE0MDY0\r\n"
    "NjIyWhcNNDYxMTA5MDY0NjIyWjAfMR0wGwYDVQQKDBRPcGVuSGFybW9ueSBPcmcg\r\n"
    "T25seTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAN5heQ5K8UrLd6Z2\r\n"
    "OwlLtFR/5rPJNi336QuRlqW+B2s4AwPBg0L11RmrbtNoAU3VfziBcwLlYVnMUO6N\r\n"
    "nRe310VGmS2AqtN34kdogD/45oZgO2QmvA9Ka5+7UsEnyg8F42nwfS17nlZOHQZi\r\n"
    "8XFhE/sL8gvqZSD8RWwXJ2U9SOWRtqKKPYihVGPhBoHDKK8FgWh7WuORGjbIy3yY\r\n"
    "2CJZz4xsw+WSscCXyzk5c2Vg8H7yVW8mIn/svvxzdEI2pZfheSp4dPOQAD0RxLMz\r\n"
    "5TdkJVEmEgOv+f07Srn7dTcMaYCiNK5tl/a9KDwDlJI8z0aEbn3aH8hsYjddY7Vr\r\n"
    "nVn/d0ECAwEAAaNTMFEwHQYDVR0OBBYEFDjIx40C25PjvzX4GYJeYlbiLr2uMB8G\r\n"
    "A1UdIwQYMBaAFDjIx40C25PjvzX4GYJeYlbiLr2uMA8GA1UdEwEB/wQFMAMBAf8w\r\n"
    "DQYJKoZIhvcNAQELBQADggEBAB9rq3neSL8C/mRzRbEnwQGv17rA4mFIJtlj+ozu\r\n"
    "uIxPJRkKWWeCSjpl5v7pzwsXa2zQgvUDEO5VXtq0yfbjvmnaKsY6V0SOZwNgPKdX\r\n"
    "wZqRNhe5ijqSfiNj8iBLjd7oODhnAzgCmh1uKh+mjV8CcHBSwnyJ79WGaKEfPOBM\r\n"
    "1yUnjILhSJwex2bGa0sd5wQWc+aF6GRzH3VTVXDfqdG/V3uJeKVOXfKv9wKVtBQd\r\n"
    "ySaFyenjBiTwY9O8UdbEgwLpjKFiLvGXwFuo4UgG0L2AxQPKN6ak29kjZYPe46T3\r\n"
    "imNN7sWq9M282HZS+PHsq7wMGryA0nqCwDk7H4+4PllRksc=\r\n"
    "-----END CERTIFICATE-----\r\n";

#endif /* CM_CERT_DATA_SAN_H */
