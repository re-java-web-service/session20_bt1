package com.ems.service;

import com.ems.dto.AuthResponse;
import com.ems.dto.LoginRequest;
import com.ems.dto.RefreshTokenRequest;
import com.ems.entity.Employee;
import com.ems.entity.Token;
import com.ems.entity.TokenType;
import com.ems.repository.EmployeeRepository;
import com.ems.repository.TokenRepository;
import com.ems.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final EmployeeRepository employeeRepository;
    private final TokenRepository tokenRepository;
    private final JwtService jwtService;

    public AuthResponse login(LoginRequest request) {

        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()
                )
        );

        Employee employee =
                employeeRepository.findByUsername(
                        request.getUsername()
                ).orElseThrow();

        String accessToken =
                jwtService.generateAccessToken(employee);

        String refreshToken =
                jwtService.generateRefreshToken(employee);

        saveToken(employee, accessToken, TokenType.ACCESS);

        saveToken(employee, refreshToken, TokenType.REFRESH);

        return new AuthResponse(
                accessToken,
                refreshToken
        );
    }

    private void saveToken(
            Employee employee,
            String token,
            TokenType tokenType) {

        Token t = new Token();

        t.setTokenValue(token);
        t.setTokenType(tokenType);
        t.setRevoked(false);
        t.setExpired(false);
        t.setEmployee(employee);

        tokenRepository.save(t);
    }

    public AuthResponse refresh(
            RefreshTokenRequest request) {

        Token token =
                tokenRepository
                        .findByTokenValue(
                                request.getRefreshToken())
                        .orElseThrow();

        if (token.isRevoked()
                || token.isExpired()) {
            throw new RuntimeException("Invalid token");
        }

        Employee employee =
                token.getEmployee();

        String newAccessToken =
                jwtService.generateAccessToken(employee);

        saveToken(
                employee,
                newAccessToken,
                TokenType.ACCESS
        );

        return new AuthResponse(
                newAccessToken,
                request.getRefreshToken()
        );
    }

    public void logout(String username) {

        Employee employee =
                employeeRepository
                        .findByUsername(username)
                        .orElseThrow();

        List<Token> validTokens =
                tokenRepository
                        .findAllByEmployeeIdAndExpiredFalseAndRevokedFalse(
                                employee.getId());

        validTokens.stream()
                .forEach(token -> {
                    token.setExpired(true);
                    token.setRevoked(true);
                });

        tokenRepository.saveAll(validTokens);

        SecurityContextHolder.clearContext();
    }
}
