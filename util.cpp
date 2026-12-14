#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdio.h>
#include "util.h"

#include <aws/core/Aws.h>
#include <aws/core/client/ClientConfiguration.h>

Aws::Client::ClientConfiguration create_aws_config(std::string region) {
    Aws::Client::ClientConfiguration awsConfig;

#ifdef AWS_SDK_USE_SYSTEM_PROXY
    awsConfig.allowSystemProxy = true;
#endif

    if (region.length() > 0) {
        awsConfig.region = region;
    }

    const char* endpoint = std::getenv("AWS_ENDPOINT_URL");
    if (endpoint != nullptr) {
        awsConfig.enableEndpointDiscovery = false;

        std::string url(endpoint);
        std::string scheme;
        std::string::size_type pos = url.find("://");
        if (pos != std::string::npos) {
            // Remove the scheme part (e.g., "http://")
            scheme = url.substr(0, pos);
            for (size_t i = 0; i < scheme.length(); i++) {
                scheme[i] = (char)tolower((unsigned char)scheme[i]);
            }
            url = url.substr(pos + 3);
        }
        // Only an explicit http:// (e.g. localstack) selects plain HTTP; a URL
        // with no scheme, or any other scheme, keeps HTTPS with verification.
        bool plain_http = (scheme == "http");
        awsConfig.endpointOverride = Aws::String(url);
        awsConfig.scheme = plain_http ? Aws::Http::Scheme::HTTP : Aws::Http::Scheme::HTTPS;
        awsConfig.verifySSL = !plain_http;
    }

    return awsConfig;
}
