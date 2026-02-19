import { devat } from "./devat/dist";

const secret = process.env.DEVAT_SECRET;

const token = devat.createToken({ userId: 123 }, secret!, 60);
console.log("Generated Token:", token);

try {
    const payload = devat.verifyToken(token, secret!);
    console.log("Verified Payload:", payload);
} catch (err) {
    console.error("Token verification failed:", err);
}   

try {
    const expiredToken = devat.createToken({ userId: 123 }, secret!, -10); // Expired token
    devat.verifyToken(expiredToken, secret!);
} catch (err) {
    console.error("Expired token verification failed as expected:", err);
}