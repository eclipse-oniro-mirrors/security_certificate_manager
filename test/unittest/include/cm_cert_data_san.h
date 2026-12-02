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
    "MIIDJzCCAg+gAwIBAgIUdq34DdE5zw3tYv7ptdEJgPxW7zswDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMjAxMDMxNDUwWhcNNDYxMTI2MDMxNDUw\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "AKpQc7Z6kYLKg6aqoKqKeXWKNwQ40yFd6Za5Ym/HF7eyuHVkBkaGoxiBHu5jJkqK\r\n"
    "ZdkK5yhFOCB+7sjNIuKcoy+naoJKLlCjLSLSSszd58WV7vELqQlIF64doZsZe1RS\r\n"
    "NI6aG0uPAHyuM1Q2yFJ2Zm8L7gHaULQZwOHkzylbsQUBKB2UzIJBAmk292fW2bMY\r\n"
    "qSljOzZlAQUysnThrnLFeeJ9qparI7hfgyLmuG0ZW8tGOpwxQXwzzHqFYr70kPBT\r\n"
    "oZgcOXnGgeTYI1qWHMR+w3tTJL3Nk0azZiMtub2hCJo8pubLuHEK9SdDI0ikOCpU\r\n"
    "wgNbBu7Va4GzUcUG7VoxxzsCAwEAAaN/MH0wDwYDVR0TAQH/BAUwAwEB/zAdBgNV\r\n"
    "HQ4EFgQUetp3QPxOB5mP4Z8eLm/Ir3A32qUwHwYDVR0jBBgwFoAUetp3QPxOB5mP\r\n"
    "4Z8eLm/Ir3A32qUwKgYDVR0RBCMwIYEfYWRtaW5Ac2FuLWVtYWlsLm9wZW5oYXJt\r\n"
    "b255LmNvbTANBgkqhkiG9w0BAQsFAAOCAQEAJZ+XykD4hMcKbStFnroqKPXZx9/5\r\n"
    "iMKBqZus03cSHGhyrI63UCqJ11ywfP1+BXyyzDveZymHf3kaAeUKu0fF3PK/sGZ6\r\n"
    "JoEncrQZRcdf/X7HwpH0Ta1+V1W+XLiT8zlAkUzf+BSCDXRtF5EVF1M+sBTqTDeY\r\n"
    "nRmE3PMroN/7pDHH3LcAWj+ZVoH/wn8cvUX9hFQuDALQuIC3MVgFu3JBAXMT/u4R\r\n"
    "1xyTZXlXa0eDvDZ8sQ2f40EZW0u13vEZct7OAsiTjdsNWgR1FpxTT4NdvACFkk25\r\n"
    "i9RPU7X9Q2Ne/lQOIMTvopaFuecz8Kw2xP5ySIaYqNPEPbYCOy+EYr1rZA==\r\n"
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

/* subject: C=CN (no CN/OU/O), SAN: otherName(UPN UTF8String): upn@san-othername.openharmony.com */
static char g_sanCertOtherName[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDKTCCAhGgAwIBAgIUDoi62uzZKDccrdPa10d9ZhhCxEEwDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMTMwMTI0MTA1WhcNNDYxMTI1MTI0MTA1\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "AI/UCN46GpH9f4MFxnecXrHjIy1SO0V8BbeUGBso+8j+HFlhwH77RL0UxOZq6ZRN\r\n"
    "OAx8myTzz5yXuyui4ezurS95ycAlR/uuvEtiIZUts4n4eoid+0FqXKQvKZx+yraY\r\n"
    "HxM9zsbuBxwJn6N/NhAKJaDSYqaLK2j74LY7W5BJlsukmtZEtHK8hzfHGw0/sAeq\r\n"
    "OiTsRQcSkgKA8y4tz5YLG1ig48+oOWV1L6DkF6/+ni8oEhLKyNa6FJgOvSxWzv8t\r\n"
    "N85sShmPX6u2a1hQNItMlprOlUtvIYr15P2yGEhMuTtVNIw5mXifvI8CpZqC9mFH\r\n"
    "vQm35koz4YCS1nI59KhG7TkCAwEAAaOBgDB+MA8GA1UdEwEB/wQFMAMBAf8wDgYD\r\n"
    "VR0PAQH/BAQDAgEGMB0GA1UdDgQWBBTIWXsqXNi4L056FdBfn4kglyhltzA8BgNV\r\n"
    "HREENTAzoDEGCisGAQQBgjcUAgOgIwwhdXBuQHNhbi1vdGhlcm5hbWUub3Blbmhh\r\n"
    "cm1vbnkuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQAGjz+gl7wa3YWoXNxtof8jdUUB\r\n"
    "gcyWRNHJIfTODI4iVhHpP1PeoZDtJbrZOcYS11DwCOGM4F0C5KXVdjUZvPtQm9xN\r\n"
    "D3R1p3UYvThrF0YO/2kG0txGX6KaA3ndDfxlvH+bOfKUY7/IBN4b/r4voKrSMmQr\r\n"
    "CNfxq1k9UaHEg3pMIkuffGyF1tsAsgXTf7n1N87iN3ydfFkbG0N6dsYeWnrQzzAq\r\n"
    "hrtFaLyK624mytYXCIa4uFHh9uNhPkXyzNl3bVVdeOE+JPCLk2oz8QqxvlZ8Mfd/\r\n"
    "EOo5J85vsxaPY2jOeg7UQaUaZtoSiMYxamaz68E0fHNcb7AyzgKp7vWBC9ry\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: dirName: CN=ca-san-dirname.openharmony.com,O=OpenHarmony Dir SAN,C=CN */
static char g_sanCertDirName[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDTzCCAjegAwIBAgIUDv3++Nf0LRdQ15v4Sl/JRAIDzEAwDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMTMwMTI0MTA2WhcNNDYxMTI1MTI0MTA2\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "ALLDLsM9qy2s6eNDKoq2VEjYFCGcysjMXF+uKh2jtLOonZ3LHPchxAsCy9YE0Xae\r\n"
    "GySvVMM0jS90l68CYjXioMAUFyx26zsgtUXQMx4thyZkU3mrMexAOEKQ2kcc9e7n\r\n"
    "oMOYk27cOi3DpQ1o9Ol7Rj3Sa6ljcqfG+nZDeN2UO7+xf26+3lCAiZ6GW0fS0SQ+\r\n"
    "GUjwS//3TqU2ZxoHWqmxiL6CCJXrHD5YpywC7e3Q6Ea1I2cyfdUlxcYEvOyHGkNa\r\n"
    "VGIK3UjCMPbqKcwY5Ccxy4Ec+T21u0BBet0ll2gquKgWT+I65iYc5ZJd3zkWOVLu\r\n"
    "yKMqClUA+aYAQnMch5R+LIECAwEAAaOBpjCBozAPBgNVHRMBAf8EBTADAQH/MA4G\r\n"
    "A1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUn1Fb3HoWto5/AsRia8RqCebCvv4wYQYD\r\n"
    "VR0RBFowWKRWMFQxCzAJBgNVBAYTAkNOMRwwGgYDVQQKDBNPcGVuSGFybW9ueSBE\r\n"
    "aXIgU0FOMScwJQYDVQQDDB5jYS1zYW4tZGlybmFtZS5vcGVuaGFybW9ueS5jb20w\r\n"
    "DQYJKoZIhvcNAQELBQADggEBALGtLKIfx6U8G2UutlokB7LQbecjIoAtGBNAAjbV\r\n"
    "yEBDIR2Y4V/HkG+HmxsipEVNnufVwnOjQyPCTrmzNc3ajtDGlZ93V67DsT+BMY54\r\n"
    "bzChUSe4uCcUzqTWynQofpyT9iA8QDLwBrBgt8BB5RVOvww5q7Ek4u9hCpmaDVaR\r\n"
    "cH8Xy05flPp1+0InRExnoTbpnzkIxpanZ1K9ockIpxVicFAvbwCL+1FOoIQMQsys\r\n"
    "h0IbOePrUaNPvur/2/ae+SpRajHijGUxYY4JV6apLyAwU1ifX+EQBb1s1mkPhWtR\r\n"
    "M/H34OvX5JiReqLXpT9+zV80A2GH76IU2CP4shwRn46mBQc=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: registeredID (sha256WithRSAEncryption OID) */
static char g_sanCertRid[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDADCCAeigAwIBAgIUKHFZ4jmFcR0YU/Fo5k/8a9pN0KwwDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMTMwMTI0MTA2WhcNNDYxMTI1MTI0MTA2\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "AKre//sWVTghc8mju6/phKAGWzVkR4e5ZnGCATm8F5n4Njk3ZgJk9/+d3aOhUWMw\r\n"
    "TBgWCFuIng5b+hzo0fFRU4jXMZFZM8VdtMiFc5vylPnIvkpk5keh8F3xrjT01HSl\r\n"
    "pEk/9RZ+aadfjZ1AhKAG6QQtvNbRUahQVHr3sfdG6e5cHA0CS4/IpC6kXXMc2Eb5\r\n"
    "7bEE8swbJ2UHYFq81oz34fXUCFAPc1hyZKgJGVnIQg6oVGA61KXccHC/SfjVuOpQ\r\n"
    "ns8+Cyrvw4L7Sgd1JWcBmTqtNWLrKXIl6L3iaR+eOq4bEMd5a7ynjhtsy7A0cxtj\r\n"
    "0tQ/JByTVoxP/vF5SnIvR1sCAwEAAaNYMFYwDwYDVR0TAQH/BAUwAwEB/zAOBgNV\r\n"
    "HQ8BAf8EBAMCAQYwHQYDVR0OBBYEFH76SM39c7zT/67kVNTijQWOdr3DMBQGA1Ud\r\n"
    "EQQNMAuICSqGSIb3DQEBCzANBgkqhkiG9w0BAQsFAAOCAQEAE5HqobysqjXcjhdh\r\n"
    "6CNSn69zGbq3w9qH3YBAB59GUZT5XuhG+p+6hJBNZ2kpvqvcXVnro5FBE6/u8K2u\r\n"
    "AmU4rdkqhb6S12kz4YGEd/36LD7POpYZpwF7IRc5ytRMIEVY8JwWF3UfYFEXdMiA\r\n"
    "VDvrgB79L830En7sXgDqQAYbCIUEvk7eVu47miNJFJ6Ol+2sBvB875n6AFvkvMUL\r\n"
    "FRd5NxsPvIoimNwiMw9OtCNfhwLRJbRuvJF0LRkL9y7kDfbGxCZjDCw1b6j625ir\r\n"
    "Ob6YgaoEcmxe7COWqScAlYKelZSP81H5uzO60rCW06oCuf0ssMo+Ho0qNjna4Bt9\r\n"
    "qYG1Wg==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: registeredID with a 165-char dotted text (longer than the alias buffer) */
static char g_sanCertRidTooLong[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIDRjCCAi6gAwIBAgIUFB29sF79F9zeCfGG7WiTuOVHrpwwDQYJKoZIhvcNAQEL\r\n"
    "BQAwDTELMAkGA1UEBhMCQ04wHhcNMjYxMTMwMTI0NTE2WhcNNDYxMTI1MTI0NTE2\r\n"
    "WjANMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\r\n"
    "ANE98sKZdQxQ6X+mSQ5GU1vKGKtSg9dMWWD0KD2HBpg9mkpqwUUwPDbTDLHUM/it\r\n"
    "62he/Yp+Sp1hmjDNgoBk6Ar/LO7QDDKgldjpkID3MgkseXy8HoU+r6wHlQTznAbX\r\n"
    "gqDWjgm25xPZoAqZ4Odh5bf+SPAhWBbzzjxe+1cRmFMQmnM+EiwJ+j7Wkk9xOK/R\r\n"
    "Lgr86nKJwP/Fbso2I1CNNpFrR8fbhDgzmNpwTsffkVKjMmjxUye0dvhLdyfGBopr\r\n"
    "IPgqapaI1qENhnPM1Tb+nZBtM4QhK83tO0wOoX88K4iuBsJl90SM59UTytbUa6GZ\r\n"
    "ztMt3a0ZWdm7vRu978CccvMCAwEAAaOBnTCBmjAPBgNVHRMBAf8EBTADAQH/MA4G\r\n"
    "A1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUVILawsLknu3XjrkFarcW3M+FIAQwWAYD\r\n"
    "VR0RBFEwT4hNaYG54PTprIGv+4uq7+jlivHmghWBueD06ayBr/uLqu/o5Yrx5oIV\r\n"
    "gbng9Omsga/7i6rv6OWK8eaCFYG54PTprIGv+4uq7+jlivHmghUwDQYJKoZIhvcN\r\n"
    "AQELBQADggEBADp47YmI9yh//TarlSsuxyhflPosn+vTPqhWDw+CAusoKMXBeGYz\r\n"
    "oAaHaXvCJNXcsB1J+8I0FOZTR1Wb5/d6Nu5ZkYooVzDImgu/ao15+n8152EHdoaL\r\n"
    "w4cpIiXZxQeru0w6GzH9r3v8xc7RbVkfTh8dl+ZMxy9G3Rx421sVwfW2xQnXTYkK\r\n"
    "xO6QrXGvIIJ6/7qp10KwJlAZAY03wM/bCq4cxNnJCICLwIXmmvuXQT+q6YJiTYj3\r\n"
    "z8xUaEkNYI8cx07wjwu22k9w5/x37Fbc5h9sSMkSMlrmzGJEyZopvyJDqoFotZ6y\r\n"
    "1TENHTKs/7Ks56gcvCIC2NvuHUFYVZHQE/A=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: ediPartyName partyName: edi-party@san-ediparty.openharmony.com */
static char g_sanCertEdiParty[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIC3TCCAcWgAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjExMzAxMjQwMzFaFw00NjExMjUxMjQwMzFaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtr/5daPl+vzSQfIE2RBQT26Z\r\n"
    "OXAS9itw1zfmDje9EmOLxGkn1REVDGthP1OuYF1aPg9cuucX1MB0IVfUDkE/t8dA\r\n"
    "WJw738thMcQznbq8xOy5S9tljwaXzntKwUeyiU55xUTJ1IGiwf8J8JEUujewMZ2e\r\n"
    "VtTw0K8ntkg+dK0/HgtdrSKdDJ9ojvngwOFPffjGssVh3lSyc06flnjXSUcHeKd9\r\n"
    "FMeE9OE9KHhDrVZE7xMEYI77lBK/20PsiOYh9Mpmu6IRiQxm3QPQPsJySK/+hsXs\r\n"
    "DfRE2eyrjRL8VDWNtj5qTntK9689UJy5LLNPgHHbqEB0T+YRN9u56/2DLvW1PwID\r\n"
    "AQABo0gwRjBEBgNVHREEPTA7pTmgDQwLT3Blbkhhcm1vbnmhKAwmZWRpLXBhcnR5\r\n"
    "QHNhbi1lZGlwYXJ0eS5vcGVuaGFybW9ueS5jb20wDQYJKoZIhvcNAQELBQADggEB\r\n"
    "ALNZPE5kg6MvIEzQscAwtggIIWERDfazGe5GijTmWggC994QuzF8aEbKVF2vwKVF\r\n"
    "dyHiwnNZZqZDFyAZYjIheHprBj+xNk/yI6l5dRh7aStgYIwV67GvaphF53ZHR//y\r\n"
    "4cxS5gso+T3PZXbXMnko/MKrtHT64hnyqG5aBDlLA+23CVr7M4t3+yvRYVhftgPa\r\n"
    "gNd6D2WYyiTqEqsh3CNwT9+PGula12VYttMO8bTPXOMGQo2DwfP5TrQqzomrgu0w\r\n"
    "/In7AnZLqu5i+GuwqYhip9FHVfeIfWmBlN4DAYAYcRX9tHS5XUoEdgWiFufOP5Np\r\n"
    "yTNMUzdHHN5K0NUGPtH+hIw=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: x400Address only (no printable name form) */
static char g_sanCertX400Only[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICpjCCAY6gAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjExMzAxMjQwMzJaFw00NjExMjUxMjQwMzJaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkeTwq5wJ5NFJI3Y6RL6wuwpv\r\n"
    "L/tqRPUHFN30bZCclxVwSc/+XPKR3e/MRPuLggXK5F80AgmEd6KOWLlma4gTU0lq\r\n"
    "Du/vWuB+rzLpyqCduaqBJog63eprtnsiC+T2Ni+S3Y6XQkLmGYWBsuXybJcknpbl\r\n"
    "CGrJAiBjC0wmXbPbE6WZijbMfeRoW3lUry7bjsKqW8zE52l90JUi2NOJMhh3BWDG\r\n"
    "LyaC7c1QNDl4+sWFKVuyx00Pc1NSghiYOHpMl4iDXV/JY2Ixp5snolHVDtRySV/G\r\n"
    "MC67zjfqXSaOQhckKySxkKiHwSZxDMaoWY8dxJRc6su05BjgQ35uOJCnbe4VJwID\r\n"
    "AQABoxEwDzANBgNVHREEBjAEowIwADANBgkqhkiG9w0BAQsFAAOCAQEAPGedVVEp\r\n"
    "VoemfzKpqvFjXMjmKjWQyIRGs5PIPJPb+Ax7OjiSFFiPuvKCldYFUYx0WjKQ2M6s\r\n"
    "ML3BJjNa8l17K6x3o2d4h6AN2n7F4qEbA1ASHb28LhQSJf+xU0XEhIHd84au1QO8\r\n"
    "UtsId9ypf34i9FgrdedqeKwP0pHgQ53P6NjdlipoEl3+Tweag8uY185YmCG00lk1\r\n"
    "pHm1ka+2dWKP9aLY6MyDJ2BwM2zJiqpqwSf2xI+rS8t+/xKI9qrf3lI/0X56MWPl\r\n"
    "yLi7WW5s1/IbyMqOyJSZ33V/hNzFBSaZ2jDTz+elp3emRgw9r1wQ05KJjovC5y4p\r\n"
    "D8xX7Ns9AeQcRA==\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: x400Address then registeredID (ecdsa-with-SHA256 OID) */
static char g_sanCertX400Rid[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIICsDCCAZigAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjExMzAxMjQwMzJaFw00NjExMjUxMjQwMzJaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArsdJSZub760T6+Cb7UfmcIsG\r\n"
    "bX2KZ0c0KO/SO2PFx8kvpb32e6A36FgPMn8r77cIAp39gir1hlndCjFjA3KQWDYw\r\n"
    "vVeRQlhpvwuyNPLQD20Mds+H9ZbY82MvKHB+CBatAe8SnG40XMXLc6wtQb1XnnLe\r\n"
    "kPTEpnikESLhPkmw/r6aFu5m9HCTepiUtZ0ULUOTm6b78/O432ergcGyi0SUGO2I\r\n"
    "+Bl8vh+XykyOwXJB7+w9E/pF7WYydrX98x3FEkRS6RgZ992VFuDjnbW2wXucZuFe\r\n"
    "ofiT8Pcdw80ALCWSUn+awupwu8f7TDV1rk+WgMtK+UOEo7F64w30kx8DxRWRZwID\r\n"
    "AQABoxswGTAXBgNVHREEEDAOowIwAIgIKoZIzj0EAwIwDQYJKoZIhvcNAQELBQAD\r\n"
    "ggEBAFTqFFS6LGC0SuSgMZNeDUYtIu6I9u5XbHtgG3di24ZTuTuXGfB51b0smLvp\r\n"
    "kkWqS54pExh66EJN8TY4HvXv1bZWQcfgl83EbTSjlLPd7sfR8zQr5Yp265Q6A9JO\r\n"
    "2iKlH7l0Tq4/oONUMIfVfjKLjJMBnUt4c5R1uMC+L6qEkPgEd90pKvAm8PBwQT1h\r\n"
    "Hn2TOYFQFOBZCbsQ8ZrsiirACRauBuZIY8TknDuIuaxgrXhkTEE9bz7p08Z9LvZX\r\n"
    "vLdSS+zfq3mUhCvY6gALtuleTGNFszv9fRLr5q6s7f0RbY5iOejwB6p1Bvl6Zncr\r\n"
    "E7l95kveeFClQmJ1PPYsgJO5xnc=\r\n"
    "-----END CERTIFICATE-----\r\n";

/* subject: C=CN (no CN/OU/O), SAN: otherName(non-string value) then DNS: ca.san-nonstring.openharmony.com */
static char g_sanCertOtherSeqDns[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIIC0TCCAbmgAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjExMzAxMjQwMzJaFw00NjExMjUxMjQwMzJaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0/TtntFP6PMqyq0dR57y/AjL\r\n"
    "/y7g5pEqo3FzSuLCQOl5/Y7C7805kvURvWbqOQNIxWBevd49OaMBmN7Sm9tH9I90\r\n"
    "e/G3MDB5KUP1DN6x3efXyDQLvP2D7+btB3y4TbOjJTeL/m7Y6zKnEwJSjElxwdf9\r\n"
    "5cjkKbj6lIMG4Nc81oQOh2FQ9EP2MiZrjxYuXg5YM9KIz8QAI/+C7s7YvviDiLBK\r\n"
    "z0n7rKPcBYsAmF/xi8ib6Z1TjyFiOnxyHh7frPWdik/aN+3RrL7mPGLLWis0oBU3\r\n"
    "s00ZjvAKdt41umW/sVMjlIQyC2K0qdVOodQDnDYi4ZMUTwO4x4nL34jdgGHwQQID\r\n"
    "AQABozwwOjA4BgNVHREEMTAvoAsGAyoDBKAEMAIFAIIgY2Euc2FuLW5vbnN0cmlu\r\n"
    "Zy5vcGVuaGFybW9ueS5jb20wDQYJKoZIhvcNAQELBQADggEBAMaRpGASn0Q70OAG\r\n"
    "3ok4egbCfu3De1gGSlurc/RLp7W1iAuHZAZzsiV7gZJ74G2QRx1vGK5NFRblHkCG\r\n"
    "1N2YrMx1MQmSpTO4odtzxwL99Ftv/Lu9EOS9xqWC2/ZiJU50abAljXXTwA7gkv+V\r\n"
    "O0OsLsw3+WRoyLxPnwbbQJCKAh3irajz7hWS1hD4zpNctN+1XSGflhN/7tQZn5GI\r\n"
    "sEnVeiMHX2D+hZN/vq3pPi+wSjxYEdHFHIdueQlpQlz4E7vg/PQp0qKteZI/tcab\r\n"
    "iYMt2TDxunkX1JSBuhbEnQ7GUyHMZ2ORNZMWbGc00h1cb+4zOCzZC6goWAoMARON\r\n"
    "FIinZVY=\r\n"
    "-----END CERTIFICATE-----\r\n";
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

/* subject: C=CN (no CN/OU/O), SAN: dirName(O=270 chars, longer than NAME_MAX_SIZE) then DNS:usable.san-dirnamelong.openharmony.com */
static char g_sanCertDirNameTooLong[] =
    "-----BEGIN CERTIFICATE-----\r\n"
    "MIID+zCCAuOgAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NTdaFw00NjExMjYxNDI4NTdaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0lM3Nf/kCK6IkeAz4n0ogmup\r\n"
    "KJ/rmTkgD7EG70V8wQaITJyhNMw909nHNw12nBNXeydPOTK054TPcP/RQIweYcDq\r\n"
    "WLk5Y9v3Qc3J5p+Fuy1a4ZTScZM7LPgAgRqH6L5O6fEqq0rp/Q0oaYfC+VrHu595\r\n"
    "TCul2DXpGPgC79RQL1D0wZTmfconbwRciD1VvSG/FoAK0YsqVWDtdWle/lj30AYt\r\n"
    "mv2RXQMASOeLJbnNoM7WhS4cx/hmaUunqzbe0fUCFPr59kb0Ies2ZCbOwYs13z/w\r\n"
    "pf2YimEzwfpSC18l2aCWwzqs+isHT/RGmQ9G9aqnPx1EDjmgnkmP75DgIYuTAwID\r\n"
    "AQABo4IBZDCCAWAwggFcBgNVHREEggFTMIIBT6SCASMwggEfMYIBGzCCARcGA1UE\r\n"
    "CgyCAQ5vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29v\r\n"
    "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb2+CJnVzYWJsZS5zYW4t\r\n"
    "ZGlybmFtZWxvbmcub3Blbmhhcm1vbnkuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQB3\r\n"
    "ZO4NmobUDVzqY8/uuux8zHaOLymo5wwnnO3YdW1efiEBzfwox0+gjkdDax4kkG6Y\r\n"
    "bsUBu2KQQUtJUS1yufe36zw84gmS7d6rNfH5SsCqfdxh2z8ntmwiTLSHxVbO7igg\r\n"
    "mpecbSdsizDc0E6ZGQydmQBKlQIdIb0nh47qMckQiqDfcbY3aQQ9QkfVEXvezlUF\r\n"
    "mecfFW8FRJxzAY3WY1MAbUoxm8Lo6OWxWtYKrQXHjSE+2iEsZsqR0ZTjVfMzv32t\r\n"
    "fVyGwqEc3p4yltFFIp5PCJjGl4zNY4PqtotBm6rqKxSO9IXJveOssYGtgVGV9Iay\r\n"
    "x5cBcFqUHiPI/yR2lNr9\r\n"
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
    "MIICyzCCAbOgAwIBAgIBATANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJDTjAe\r\n"
    "Fw0yNjEyMDExNDI4NThaFw00NjExMjYxNDI4NThaMA0xCzAJBgNVBAYTAkNOMIIB\r\n"
    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn1qIoVpSk2W0DW2/7CNsIDqd\r\n"
    "ZnbubTlYxrfZtr2+srL7BKUMZn3hltqvZzBOjj/CxgVaA2HyvTdU+yk2brLtOjDY\r\n"
    "iQ/gakX7yDpvCYDWP6nz4qU4Q2VBdlLdEtG8f+k+FuhZ0pg9FxTSIvyxzxjCXDvH\r\n"
    "a+ahvOI9/Z6tuNQHF0zU7M0DsSannRzDdSyL7JIwwrmljQ5UIw0faKCQgLLu+p2l\r\n"
    "ETd0s7U98J/Dd5yffjai+lrVpYN0wP0vMI/Q9z3fHcBGYxJjI8V7R7uNL44uZ7i/\r\n"
    "NtDolfwp66hfr7tON+tLL0nzRsasFzkL+OyJ/gm08ipy8nbSbJhFVN0z+ySZQQID\r\n"
    "AQABozYwNDAyBgNVHREEKzApoCcGBCoDBAWgHxQddGVsZXRleEBvdGhlci5vcGVu\r\n"
    "aGFybW9ueS5jb20wDQYJKoZIhvcNAQELBQADggEBADP+3gBZiP6IpcuiuzXHL0gv\r\n"
    "yLVFhuCxFYbFjdIEflVWwSICYbZF9WO40qa8k2SmJ2nw+7MAj1oFN7UJ97SO87Zh\r\n"
    "tsLWF3s9iXEuW7yaI4DbZVTi5U7lW+uhZfBOfVUHlpJ2qu2E9yP1OdjPAVJCfVpH\r\n"
    "v85MHbL9dNT74Da3PjKYrY03/7RSX7K4oK6AtBxSHrZp4TeNdXy64omTp0CgeCGl\r\n"
    "tX3TLTMzqHvZrXQDkOlerSN6y/5qgOkXHczMsQvbN2wfZ3Ks5le2GK3l9n909pes\r\n"
    "xxvAqoSpX/fXAuDmuVeSucSbICHFK59u/T8GiDoBnBj+vSWDeXSWgIhEk3kxa78=\r\n"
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

/* subject: C=CN + CN(150 chars, longer than MAX_LEN_CERT_ALIAS but shorter than NAME_MAX_SIZE): alias derivation fails with BUFFER_TOO_SMALL */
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
/* subject: C=CN (no CN/OU/O), SAN: otherName with a malformed BMPString (lone surrogate D800, no UTF-8 form) then DNS:usable.san-bmpbad.openharmony.com */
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
#endif /* CM_CERT_DATA_SAN_H */
