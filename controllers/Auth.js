const bcrypt = require("bcrypt");
const User = require("../models/user");
const jwt = require("jsonwebtoken");
require("dotenv").config();

exports.signup = async (req,res)=>{
    try{
        //get data
        const {name,email,password,role} = req.body;
        const existingUser = await User.findOne({email});

        if(existingUser){
            return res.status(400).json({
                success :false,
                message:'User already Exists',
            });
        }
        let hashedPassword;
        try{
            hashedPassword = await bcrypt.hash(password,10);
        }
        catch(err){
            return res.status(500).json({
                success:false,
                message:'error in hashing password',
            })
        }
        //create user
        const user = await User.create({
            name,
            email,
            password: hashedPassword,  // ✅ correct!
            role
        });

        return res.status(200).json({
            success:true,
            message:'User created Successfully'
        })
    }
    catch(error){
        console.error(error);
        return res.status(500).json({
            success:false,
            message: 'User cannot be registered'
        })

    }
}


//login
exports.login = async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                success: false,
                message: 'Please fill the data carefully',
            });
        }

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(401).json({
                success: false,
                message: 'User is not registered',
            });
        }

        const isPasswordMatch = await bcrypt.compare(password, user.password);

        if (!isPasswordMatch) {
            return res.status(403).json({
                success: false,
                message: 'Password Incorrect',
            });
        }

        const payload = {
            email: user.email,
            id: user._id,
            role: user.role
        };

        const token = jwt.sign(payload, process.env.JWT_SECRET, {
            expiresIn: "2h"
        });

        const userObj = user.toObject();
        delete userObj.password;
        userObj.token = token;

        const options = {
            expires: new Date(Date.now() + 3 * 24 * 60 * 60 * 1000),
            httpOnly: true,
            secure: process.env.NODE_ENV === "production", // Optional for HTTPS
            sameSite: "strict"
        };

        res.cookie("ayushi", token, options).status(200).json({
            success: true,
            token,
            user: userObj,
            message: 'User Logged in successfully'
        });

    } catch (error) {
        console.error("Login Error:", error);
        return res.status(500).json({
            success: false,
            message: 'Login failure',
        });
    }
};
