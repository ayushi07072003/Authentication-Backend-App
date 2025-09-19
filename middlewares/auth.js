// auth ,isStudent, isAdmin

const jwt = require("jsonwebtoken");
require("dotenv").config();

exports.auth = (req, res, next) => {
  try {
    const token =
      req.cookies?.ayushi ||                       // cookie
      req.body.token ||                            // body
      req.header("Authorization")?.replace("Bearer ", ""); // header

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Token missing",
      });
    }

    try {
      const payload = jwt.verify(token, process.env.JWT_SECRET);  // ✅
      req.user = payload;
    } catch (error) {
      return res.status(401).json({
        success: false,
        message: "Token is invalid",
      });
    }

    next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Something went wrong while verifying token",
    });
  }
};

exports.isStudent = (req,res,next)=>{
    try{
        if(req.user.role != "Student"){
            return res.status(401).json({
                success:false,
                message:'this is a protected route fo students',
            });
        }
        next();
    }catch(error){
        return res.status(500).json({
            success :false,
            message:'User role is not matching',
        })
    }
}

exports.isAdmin = (req,res,next)=>{
    try{
        if(req.user.role != "Admin"){
            return res.status(401).json({
                success:false,
                message:'this is a protected route fo Admin',
            });
        }
        next();
    }catch(error){
        return res.status(500).json({
            success :false,
            message:'User role is not matching',
        })
    }
}