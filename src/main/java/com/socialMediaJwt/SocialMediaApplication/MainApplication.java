package com.socialMediaJwt.SocialMediaApplication;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import javax.crypto.SecretKey;
import jakarta.servlet.http.HttpServletRequest;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

@SpringBootApplication
@RestController
public class MainApplication {

	private static final Logger logger = LoggerFactory.getLogger(MainApplication.class);

	// ====== In-Memory Storage ======
	private final List<User> users = new ArrayList<>();
	private final List<Post> posts = new ArrayList<>();
	private final AtomicInteger postIdCounter = new AtomicInteger(1);

	// JWT secret key
	private final SecretKey secretKey = Keys.secretKeyFor(SignatureAlgorithm.HS256);

	public static void main(String[] args) {
		SpringApplication.run(MainApplication.class, args);
	}

	// ====== Models ======
	static class User {
		String username;
		String password;
		User(String username, String password) {
			this.username = username;
			this.password = password;
		}
	}

	static class Post {
		int id;
		String content;
		String createdBy;
		int likes = 0;
		Post(int id, String content, String createdBy) {
			this.id = id;
			this.content = content;
			this.createdBy = createdBy;
		}
	}

	static class AuthRequest {
		public String username;
		public String password;
	}

	static class PostRequest {
		public String content;
	}

	private String generateToken(String username) {
		return Jwts.builder()
				.setSubject(username)
				.setIssuedAt(new Date())
				.setExpiration(new Date(System.currentTimeMillis() + 60 * 60 * 1000)) // 1 hour
				.signWith(secretKey)
				.compact();
	}

	// ====== Utility: Validate JWT ======
	private String validateTokenAndGetUsername(String token) {
		try {
			return Jwts.parserBuilder()
					.setSigningKey(secretKey)
					.build()
					.parseClaimsJws(token)
					.getBody()
					.getSubject();
		} catch (JwtException e) {
			logger.error("Invalid token: {}", e.getMessage());
			return null;
		}
	}

	// ====== API: Sign up ======
	@PostMapping("/users/signup")
	public ResponseEntity<String> signup(@RequestBody AuthRequest request) {
		logger.info("Signup request for user: {}", request.username);

		if (users.stream().anyMatch(u -> u.username.equals(request.username))) {
			return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("User already exists");
		}
		users.add(new User(request.username, request.password));
		return ResponseEntity.ok("User registered successfully");
	}

	// ====== API: Login ======
	@PostMapping("/users/login")
	public ResponseEntity<?> login(@RequestBody AuthRequest request) {
		logger.info("Login attempt for user: {}", request.username);

		Optional<User> user = users.stream()
				.filter(u -> u.username.equals(request.username) && u.password.equals(request.password))
				.findFirst();

		if (user.isPresent()) {
			String token = generateToken(user.get().username);
			return ResponseEntity.ok(Map.of("token", token));
		} else {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid credentials");
		}
	}

	// ====== API: Create Post ======
	@PostMapping("/posts")
	public ResponseEntity<?> createPost(@RequestBody PostRequest request, HttpServletRequest httpRequest) {
		String username = getAuthenticatedUser(httpRequest);
		if (username == null) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid or missing token");
		}

		int id = postIdCounter.getAndIncrement();
		posts.add(new Post(id, request.content, username));
		logger.info("Post created by {}: {}", username, request.content);
		return ResponseEntity.ok("Post created with ID: " + id);
	}

	// ====== API: Like Post ======
	@PostMapping("/posts/{id}/like")
	public ResponseEntity<String> likePost(@PathVariable int id, HttpServletRequest httpRequest) {
		String username = getAuthenticatedUser(httpRequest);
		if (username == null) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid or missing token");
		}

		Optional<Post> post = posts.stream().filter(p -> p.id == id).findFirst();
		if (post.isEmpty()) {
			return ResponseEntity.status(HttpStatus.NOT_FOUND).body("Post not found");
		}

		post.get().likes++;
		logger.info("{} liked post ID {}", username, id);
		return ResponseEntity.ok("Post liked");
	}

	// ====== API: Delete Post ======
	@DeleteMapping("/posts/{id}")
	public ResponseEntity<String> deletePost(@PathVariable int id, HttpServletRequest httpRequest) {
		String username = getAuthenticatedUser(httpRequest);
		if (username == null) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid or missing token");
		}

		Optional<Post> post = posts.stream().filter(p -> p.id == id).findFirst();
		if (post.isEmpty()) {
			return ResponseEntity.status(HttpStatus.NOT_FOUND).body("Post not found");
		}

		if (!post.get().createdBy.equals(username)) {
			return ResponseEntity.status(HttpStatus.FORBIDDEN).body("You can only delete your own posts");
		}

		posts.remove(post.get());
		logger.info("Post ID {} deleted by {}", id, username);
		return ResponseEntity.ok("Post deleted");
	}

	// ====== API: List Posts ======
	@GetMapping("/posts")
	public List<Post> listPosts() {
		logger.info("Listing all posts");
		return posts;
	}

	// ====== Helper: Extract Authenticated User ======
	private String getAuthenticatedUser(HttpServletRequest request) {
		String authHeader = request.getHeader("Authorization");
		if (authHeader != null && authHeader.startsWith("Bearer ")) {
			String token = authHeader.substring(7);
			return validateTokenAndGetUsername(token);
		}
		return null;
	}
}
