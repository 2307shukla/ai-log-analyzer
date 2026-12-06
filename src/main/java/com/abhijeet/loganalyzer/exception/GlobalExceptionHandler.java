package com.abhijeet.loganalyzer.exception;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Turns failures into readable JSON instead of Spring's Whitelabel error page.
 *
 * Without this, every provider error - bad key, exhausted quota, wrong model -
 * looks identical: a blank 500.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(MissingServletRequestParameterException.class)
    public ResponseEntity<Map<String, Object>> missingParameter(MissingServletRequestParameterException ex) {
        return ResponseEntity.badRequest()
                .body(body("Missing parameter: " + ex.getParameterName(), null));
    }

    @ExceptionHandler(org.springframework.http.converter.HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> unreadable(
            org.springframework.http.converter.HttpMessageNotReadableException ex) {
        return ResponseEntity.badRequest().body(body("Request body must be JSON.", null));
    }

    /** A missing page or file is a plain 404, not a server error, and is not logged as one. */
    @ExceptionHandler(org.springframework.web.servlet.resource.NoResourceFoundException.class)
    public ResponseEntity<Map<String, Object>> notFound(org.springframework.web.servlet.resource.NoResourceFoundException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(body("Not found.", null));
    }

    /** Errors raised on purpose by the app; their messages are written for the user. */
    @ExceptionHandler(com.abhijeet.loganalyzer.security.ApiException.class)
    public ResponseEntity<Map<String, Object>> api(com.abhijeet.loganalyzer.security.ApiException ex) {
        return ResponseEntity.status(ex.status()).body(body(ex.getMessage(), null));
    }

    @ExceptionHandler(org.springframework.web.method.annotation.MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Map<String, Object>> badValue(
            org.springframework.web.method.annotation.MethodArgumentTypeMismatchException ex) {
        return ResponseEntity.badRequest().body(body("Bad value for " + ex.getName() + ".", null));
    }

    /** A wrong HTTP method (e.g. GET on a POST-only route) is a 405, not a server error. */
    @ExceptionHandler(org.springframework.web.HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> methodNotAllowed(
            org.springframework.web.HttpRequestMethodNotSupportedException ex) {
        return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED)
                .body(body("That method is not allowed here.", null));
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<Map<String, Object>> tooLarge(MaxUploadSizeExceededException ex) {
        return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE)
                .body(body("File too large. Maximum upload size is 5MB.", null));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleAny(Exception ex) {
        // The full detail goes to the server log only. Clients get a fixed message, because
        // provider errors can contain internal URLs, model names and request fragments.
        log.error("Request failed", ex);

        String message = ex.getMessage();
        HttpStatus status = HttpStatus.INTERNAL_SERVER_ERROR;
        String error = "Something went wrong. Please try again.";

        if (message != null) {
            String m = message.toLowerCase();
            if (m.contains("valid api key") || m.contains("api_key_invalid") || m.contains("api key not valid")
                    || m.contains("api key expired")) {
                // Gemini answers a missing, wrong or expired key with 400, not 401.
                status = HttpStatus.SERVICE_UNAVAILABLE;
                error = "AI is not set up on this server: the AI_API_KEY is missing or invalid. "
                        + "Everything except the AI report and chat still works.";
            } else if (m.contains("401") || m.contains("unauthorized") || m.contains("invalid api key")) {
                status = HttpStatus.UNAUTHORIZED;
                error = "The AI provider rejected the service credentials.";
            } else if (m.contains("402") || m.contains("insufficient") || m.contains("quota")
                    || m.contains("429") || m.contains("rate limit")) {
                status = HttpStatus.TOO_MANY_REQUESTS;
                error = "The AI provider is rate limited right now. Please try again shortly.";
            } else if (m.contains("404") || m.contains("model_not_found") || m.contains("not found")) {
                status = HttpStatus.BAD_GATEWAY;
                error = "The AI provider could not be reached. Please try again later.";
            }
        }

        return ResponseEntity.status(status).body(body(error, null));
    }

    private Map<String, Object> body(String error, String detail) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("error", error);
        if (detail != null && !detail.isBlank()) {
            payload.put("detail", detail);
        }
        return payload;
    }
}
