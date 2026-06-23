package com.ems.config;

import com.ems.entity.Employee;
import com.ems.repository.EmployeeRepository;
import com.ems.repository.TokenRepository;
import com.ems.security.JwtService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final EmployeeRepository employeeRepository;
    private final TokenRepository tokenRepository;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain)
            throws ServletException, IOException {

        String authHeader =
                request.getHeader("Authorization");

        if (authHeader == null ||
                !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        String jwt =
                authHeader.substring(7);

        String username =
                jwtService.extractUsername(jwt);

        if (username != null &&
                SecurityContextHolder.getContext()
                        .getAuthentication() == null) {

            Employee employee =
                    employeeRepository
                            .findByUsername(username)
                            .orElseThrow();

            boolean validToken =
                    tokenRepository
                            .findByTokenValue(jwt)
                            .map(token ->
                                    !token.isExpired()
                                            && !token.isRevoked())
                            .orElse(false);

            if (jwtService.isTokenValid(jwt, employee)
                    && validToken) {

                UsernamePasswordAuthenticationToken auth =
                        new UsernamePasswordAuthenticationToken(
                                employee,
                                null,
                                employee.getRoles()
                                        .stream()
                                        .map(role ->
                                                new SimpleGrantedAuthority(
                                                        role.getName()))
                                        .toList()
                        );

                SecurityContextHolder
                        .getContext()
                        .setAuthentication(auth);
            }
        }

        filterChain.doFilter(request, response);
    }
}
