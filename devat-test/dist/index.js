import express from "express";
import { devat } from "../devat/dist"; // pastikan path sesuai lokasi dist devat
const app = express();
const secret = "rahasia-rahasia123";
// Middleware devatVerify
const devatMiddleware = (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader)
        return res.status(401).json({ message: "No token" });
    const token = authHeader.split(" ")[1];
    try {
        const payload = devat.verifyToken(token, secret);
        req.user = payload;
        next();
    }
    catch (err) {
        return res.status(401).json({ message: err.message });
    }
};
// Route login -> buat token
app.get("/login", (req, res) => {
    const token = devat.createToken({ userId: 101, username: "DeanRabbani" }, secret, 3600);
    res.json({ token });
});
// Route protected -> harus pakai devatVerify
app.get("/protected", devatMiddleware, (req, res) => {
    res.json({ message: "Akses diterima!", user: req.user });
});
app.listen(3000, () => console.log("Server test devat jalan di port 3000"));
