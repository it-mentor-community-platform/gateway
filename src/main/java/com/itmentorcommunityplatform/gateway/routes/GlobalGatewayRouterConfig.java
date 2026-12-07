package com.itmentorcommunityplatform.gateway.routes;

import com.itmentorcommunityplatform.gateway.filter.JwtClaimsToHeaderFilter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerResponse;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import java.util.List;

@Configuration
public class GlobalGatewayRouterConfig {

    private static final List<PathPattern> JWT_CLAIMS_EXCLUDED_PATHS = List.of(
            PathPatternParser.defaultInstance.parse("/api/telegram-bot-adapter/**"),
            PathPatternParser.defaultInstance.parse("/api/api-tests-runner/**")
    );

    private final JwtClaimsToHeaderFilter jwtClaimsFilter;

    @Autowired
    public GlobalGatewayRouterConfig(JwtClaimsToHeaderFilter jwtFilter) {
        this.jwtClaimsFilter = jwtFilter;
    }

    @Bean
    @Primary
    public RouterFunction<ServerResponse> globalRouterFunction(
            RouterFunction<ServerResponse> defaultRouter) {

        return defaultRouter.filter((request, next) -> {

            boolean skipJwtClaims = JWT_CLAIMS_EXCLUDED_PATHS.stream()
                    .anyMatch(pattern -> pattern.matches(
                            request.requestPath().pathWithinApplication()
                    ));

            if (skipJwtClaims) {
                return next.handle(request);
            }

            return next.handle(jwtClaimsFilter.apply(request));
        });
    }
}