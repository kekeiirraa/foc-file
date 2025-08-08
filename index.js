const express = require("express");
const admin = require("firebase-admin");
const cors = require("cors");
const fs = require("fs");
const path = require("path");
const cookieParser = require("cookie-parser");
const multer = require("multer"); // Import multer
require("dotenv").config();

const app = express();
const PORT = 3000;

// Initialize Firebase Admin SDK
admin.initializeApp({
  credential: admin.credential.cert(require("./practicemev2-firebase-adminsdk-fbsvc-8baa5868cd.json")),
});

// Setup file storage directory
const FILE_STORE = path.join(__dirname, "file-store");
if (!fs.existsSync(FILE_STORE)) fs.mkdirSync(FILE_STORE);

// --- Middleware Setup ---
app.use(express.json());
app.use(cookieParser());
app.use(
  cors({
    origin: "http://localhost:5173", // Your React app's origin
    credentials: true,
  })
);

// Middleware to verify JWT and extract user email
function getUserEmail(req, res, next) {
  const token = req.cookies["auth-token"];
  if (!token) return res.status(401).json({ error: "No auth token" });
  admin
    .auth()
    .verifyIdToken(token)
    .then((decoded) => {
      req.email = decoded.email;
      next();
    })
    .catch(() => res.status(403).json({ error: "Invalid or expired token" }));
}

// Middleware to verify if the user is an admin
function isAdmin(req, res, next) {
    const admins = process.env.ADMINS?.split(",") || [];
    if (!admins.includes(req.email)) {
        return res.status(403).json({ error: "Forbidden: Admin access required" });
    }
    next();
}

// --- Multer Configuration for File Uploads ---
const fileFilter = (req, file, cb) => {
    // Allow only PDF and Word documents by checking their MIME type
    const allowedMimeTypes = [
        "application/pdf",
        "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    ];
    if (allowedMimeTypes.includes(file.mimetype)) {
        cb(null, true); // Accept the file
    } else {
        // Reject the file
        cb(new Error("Invalid file type. Only PDF and Word documents are allowed."), false);
    }
};

const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        // We have req.email from the getUserEmail middleware which runs first
        const userDir = path.join(FILE_STORE, req.email);
        // Ensure user directory exists, create if it doesn't
        if (!fs.existsSync(userDir)) {
            fs.mkdirSync(userDir, { recursive: true });
        }
        cb(null, userDir);
    },
    filename: function (req, file, cb) {
        // Use the original filename from the user's computer
        cb(null, file.originalname);
    }
});

const uploadMiddleware = multer({
    storage: storage,
    limits: { fileSize: 10 * 1024 * 1024 }, // 10MB file size limit
    fileFilter: fileFilter,
}).single('file'); // 'file' is the `name` of the <input type="file"> in the form


// --- Auth Routes ---
app.post("/auth/set-cookie", (req, res) => {
  const { token } = req.body;
  if (!token) return res.status(400).json({ error: "Missing token" });

  admin
    .auth()
    .verifyIdToken(token)
    .then((decoded) => {
      res.cookie("auth-token", token, {
        httpOnly: true, // Prevents client-side script access
        secure: process.env.NODE_ENV === "production", // Use secure cookies in production
        sameSite: "lax",
      });
      res.status(200).json({ email: decoded.email });
    })
    .catch(() => res.status(403).json({ error: "Invalid token" }));
});

app.post("/auth/logout", (req, res) => {
    res.clearCookie("auth-token").json({ message: "Logged out successfully" });
});

app.get("/auth/email", getUserEmail, (req, res) => {
  res.json({ email: req.email });
});

app.get("/auth/is-admin", getUserEmail, (req, res) => {
  const admins = process.env.ADMINS?.split(",") || [];
  res.json({ isAdmin: admins.includes(req.email) });
});


// --- User File Routes ---

app.post("/upload", getUserEmail, (req, res) => {
    uploadMiddleware(req, res, function (err) {
        if (err instanceof multer.MulterError) {
            // A Multer error occurred (e.g., file size limit)
            return res.status(400).json({ error: err.message });
        } else if (err) {
            // Our custom fileFilter error or another unexpected error
            return res.status(400).json({ error: err.message });
        }
        
        if (!req.file) {
             return res.status(400).json({ error: 'Please select a file to upload.' });
        }

        // Everything went fine, file is uploaded
        res.json({ success: true, message: 'File uploaded successfully!' });
    });
});

app.get("/files", getUserEmail, (req, res) => {
  const userDir = path.join(FILE_STORE, req.email);
  if (!fs.existsSync(userDir)) return res.json([]);
  res.json(fs.readdirSync(userDir));
});

app.get("/file/:filename", getUserEmail, (req, res) => {
    // SECURITY: Sanitize filename to prevent path traversal
    const filename = path.basename(req.params.filename);
    const filePath = path.join(FILE_STORE, req.email, filename);

    if (!fs.existsSync(filePath)) {
        return res.status(404).json({ error: "File not found" });
    }
    res.sendFile(filePath);
});

app.delete("/files/:filename", getUserEmail, (req, res) => {
    // SECURITY: Sanitize filename
    const filename = path.basename(req.params.filename);
    const filePath = path.join(FILE_STORE, req.email, filename);

  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "Not found" });
  fs.unlinkSync(filePath);
  res.json({ success: true });
});


// --- Admin Routes (Protected by both getUserEmail and isAdmin middleware) ---
app.get("/admin/files", getUserEmail, isAdmin, (req, res) => {
  const all = fs.readdirSync(FILE_STORE).map((dir) => ({
    user: dir,
    files: fs.readdirSync(path.join(FILE_STORE, dir)),
  }));
  res.json(all);
});

app.delete("/admin/delete/:user/:filename", getUserEmail, isAdmin, (req, res) => {
    // SECURITY: Sanitize filename
    const filename = path.basename(req.params.filename);
    const filePath = path.join(FILE_STORE, req.params.user, filename);

  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "Not found" });
  fs.unlinkSync(filePath);
  res.json({ success: true });
});

app.get("/admin/file/:user/:filename", getUserEmail, isAdmin, (req, res) => {
    // SECURITY: Sanitize filename
    const filename = path.basename(req.params.filename);
    const filePath = path.join(FILE_STORE, req.params.user, filename);
    
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "Not found" });
  res.sendFile(filePath);
});


app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));